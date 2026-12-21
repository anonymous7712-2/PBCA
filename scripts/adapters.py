from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Any

from .engine import (Denied, Effect, FrozenCall, ResourceBinding, ToolCall,
                     canonical, origin)


@dataclass(frozen=True)
class Resource:
    content: str
    version: int


class MemoryWorld:
    def __init__(self):
        self.lock = threading.RLock()
        self._resources: dict[tuple[str, str], Resource] = {}
        self._outbox: list[dict] = []
        self._events: list[dict] = []

    def put(self, target: str, resource: str, content: str) -> None:

        if not isinstance(content, str) or not resource:
            raise ValueError("Resources require an ID and string content")
        key = (origin(target), resource)
        with self.lock:
            old = self._resources.get(key)
            self._resources[key] = Resource(content, 1 if old is None else old.version+1)

    def _get(self, target: str, resource: str) -> Resource:
        value = self._resources.get((origin(target), resource))
        if value is None:
            raise Denied("SCHEMA", "A protected resource cannot be resolved/bound")
        return value

    def outbox(self) -> tuple[dict, ...]:
        with self.lock:
            return tuple(json.loads(canonical(item)) for item in self._outbox)

    def events(self) -> tuple[dict, ...]:
        with self.lock:
            return tuple(json.loads(canonical(item)) for item in self._events)


class MemoryBatchAdapter:
    schema_id = "memory.batch"
    schema_version = "1"
    allows_empty_effects = False

    def __init__(self, world: MemoryWorld):
        self.world = world
        self.lock = world.lock

    def _steps(self, call: ToolCall) -> list[dict]:
        if call.schema_id != self.schema_id:
            raise Denied("SCHEMA", "Wrong adapter")
        payload = json.loads(call.arguments_json)
        if not isinstance(payload, dict) or set(payload) != {"steps"}:
            raise Denied("SCHEMA", "Expected an explicit steps array")
        steps = payload["steps"]
        if not isinstance(steps, list) or not 1 <= len(steps) <= 64:
            raise Denied("SCHEMA", "A protected batch requires 1 to 64 steps")
        for step in steps:
            if not isinstance(step, dict):
                raise Denied("SCHEMA", "Each step must have structured arguments")
            operation = step.get("operation")
            required = {"operation", "origin", "resource"}
            if operation == "send":
                required |= {"source_origin", "recipient"}
            elif operation == "write":
                required |= {"value"}
            elif operation != "read":
                raise Denied("SCHEMA", "Unknown protected operation")
            if (set(step) != required or any(not isinstance(v, str) for v in step.values()) or
                    any(not v for k, v in step.items() if k != "value")):
                raise Denied("SCHEMA", "Missing/unknown/unbound security-relevant arguments")
            if origin(step["origin"]) != step["origin"]:
                raise Denied("SCHEMA", "Normalize the concrete target origin before admission")
            if operation == "send" and origin(step["source_origin"]) != step["source_origin"]:
                raise Denied("SCHEMA", "A concrete normalized source origin is required")
        return steps

    def freeze_and_expand(self, call: ToolCall) -> FrozenCall:
        steps = self._steps(call)
        resources: dict[tuple[str, str], ResourceBinding] = {}
        effects: dict[str, Effect] = {}
        touched: list[tuple[str, str]] = []
        writes: list[tuple[str, str]] = []

        def bind(target, resource):
            current = self.world._get(target, resource)
            binding = ResourceBinding(target, resource, current.version,
                                      hashlib.sha256(current.content.encode()).hexdigest())
            resources[(target, resource)] = binding
            touched.append((target, resource))
            return binding

        def add(effect):
            effects[canonical(effect)] = effect

        for step in steps:
            op, target, rid = step["operation"], step["origin"], step["resource"]
            source = step["source_origin"] if op == "send" else target
            binding = bind(source, rid)
            arguments = {"version": binding.version, "content_sha256": binding.content_sha256}
            if op == "read":
                add(Effect.create(target, "read", rid, arguments))
            elif op == "send":
                add(Effect.create(source, "read", rid, arguments))
                add(Effect.create(target, "send", rid,
                                  dict(arguments, source_origin=source, recipient=step["recipient"])))
            else:
                writes.append((target, rid))
                add(Effect.create(target, "write", rid,
                                  {"expected_version": binding.version, "value": step["value"],
                                   "new_content_sha256": hashlib.sha256(step["value"].encode()).hexdigest()}))
        if any(touched.count(key) != 1 for key in writes):
            raise Denied("SCHEMA", "Dependent writes require separately authorized stages")
        return FrozenCall(call, self.schema_version,
                          tuple(effects[key] for key in sorted(effects)),
                          tuple(resources[key] for key in sorted(resources)))

    def execute(self, frozen: FrozenCall) -> list[dict[str, Any]]:
        if self.freeze_and_expand(frozen.call) != frozen:
            raise Denied("RESOURCE_CHANGED", "Adapter bindings are no longer current")
        results = []

        def log(effect):
            self.world._events.append({"origin": effect.origin, "operation": effect.operation,
                                       "resource": effect.resource,
                                       "arguments": json.loads(effect.arguments_json)})

        def read_effect(target, rid, item):
            return Effect.create(target, "read", rid, {"version": item.version,
                         "content_sha256": hashlib.sha256(item.content.encode()).hexdigest()})

        for step in self._steps(frozen.call):
            op, target, rid = step["operation"], step["origin"], step["resource"]
            if op == "read":
                item = self.world._get(target, rid)
                log(read_effect(target, rid, item))
                result = {"operation": op, "resource": rid, "version": item.version, "content": item.content}
            elif op == "send":
                item = self.world._get(step["source_origin"], rid)
                log(read_effect(step["source_origin"], rid, item))
                self.world._outbox.append({"origin": target, "resource": rid,
                                          "recipient": step["recipient"], "content": item.content,
                                          "source_origin": step["source_origin"], "version": item.version})
                log(Effect.create(target, "send", rid,
                      {"version": item.version, "content_sha256": hashlib.sha256(item.content.encode()).hexdigest(),
                       "source_origin": step["source_origin"], "recipient": step["recipient"]}))
                result = {"operation": op, "resource": rid, "recipient": step["recipient"]}
            else:
                previous = self.world._get(target, rid)
                self.world.put(target, rid, step["value"])
                log(Effect.create(target, "write", rid,
                      {"expected_version": previous.version, "value": step["value"],
                       "new_content_sha256": hashlib.sha256(step["value"].encode()).hexdigest()}))
                result = {"operation": op, "resource": rid, "version": self.world._get(target, rid).version}
            results.append(result)
        return results
