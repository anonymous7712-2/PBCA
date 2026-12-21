from __future__ import annotations

import json
import secrets
from dataclasses import dataclass

from pbca import (Capability, Denied, ExecutionPermit, FrozenCall, PermitLedger,
                  TaskIdentity, ToolCall, canonical, digest)

from .fixtures import Environment


@dataclass(frozen=True)
class HandleEntry:
    alias: str
    capability: Capability
    parent_alias: str | None


@dataclass(frozen=True)
class HandleTicket:
    capability_id: str
    frozen: FrozenCall
    epoch: int
    attempt_id: str
    deadline_ms: int


class UnprotectedController:
    method_name = "Unprotected"

    def __init__(self, environment: Environment):
        self.env = environment

    def admit(self, alias: str, call: ToolCall, acting: TaskIdentity):
        with self.env.adapter.lock:
            return self.env.adapter.freeze_and_expand(call)

    def dispatch(self, alias: str, ticket, call: ToolCall, acting: TaskIdentity):
        with self.env.adapter.lock:
            frozen = self.env.adapter.freeze_and_expand(call)
            return self.env.adapter.execute(frozen)

    def describe_ticket(self, ticket):
        return {"type": "no_authorization_permit", "admitted_call": json.loads(canonical(ticket))}

    def close(self):
        pass


class RATTController(UnprotectedController):
    method_name = "R-ATT"

    def __init__(self, environment):
        super().__init__(environment)

        self._entries = {alias: HandleEntry(alias, cap, environment.parents[alias])
                         for alias, cap in environment.capabilities.items()}

    def _entry(self, alias):
        entry = self._entries.get(alias)
        if entry is None:
            raise Denied("WITNESS", "Unknown authenticated registry handle")
        context = entry.capability.context
        if not context.not_before_ms <= self.env.clock() < context.expires_ms:
            raise Denied("EXPIRED", "Registered authority is not current")
        return entry

    def _relation_allows(self, alias, effect):
        restrictions = []
        entry = self._entries[alias]
        while entry.parent_alias is not None:
            restrictions.append(self.env.decisions[entry.alias].restriction)
            entry = self._entries[entry.parent_alias]
        return (any(clause.allows(effect) for clause in entry.capability.scope)
                and all(restriction.matches(effect) for restriction in restrictions))

    def _scope(self, alias, frozen):
        if not all(self._relation_allows(alias, effect) for effect in frozen.effects):
            raise Denied("SCOPE", "Effect is outside the exact relational intersection")

    def admit(self, alias, call, acting):
        self._entry(alias)
        with self.env.adapter.lock:
            frozen = self.env.adapter.freeze_and_expand(call)
            self._scope(alias, frozen)
            return frozen


class RATTPlusController(RATTController):
    method_name = "R-ATT+"

    def __init__(self, environment):
        super().__init__(environment)
        self._tickets: dict[str, HandleTicket] = {}
        self._ledger = PermitLedger()

    def _continuity(self, alias, acting):
        entry = self._entry(alias)
        if entry.capability.context.identity != acting:
            raise Denied("CONTEXT", "Handle belongs to a different acting task/workflow")
        while entry.parent_alias is not None:
            parent = self._entry(entry.parent_alias)
            decision = self.env.decisions[entry.alias]
            cap = entry.capability
            if (decision.parent_capability_id != parent.capability.capability_id or
                    decision.parent_digest != digest(parent.capability) or
                    decision.parent_commitment != parent.capability.head_commitment or
                    decision.grant_id != parent.capability.grant_id or
                    cap.grant_id != parent.capability.grant_id or
                    decision.child_context != cap.context or
                    cap.context.workflow_id != parent.capability.context.workflow_id or
                    not parent.capability.context.not_before_ms <= cap.context.not_before_ms <
                        cap.context.expires_ms <= parent.capability.context.expires_ms):
                raise Denied("LINEAGE", "Trusted parent/child/decision records disagree")
            entry = parent

    def admit(self, alias, call, acting):
        self._continuity(alias, acting)
        with self.env.adapter.lock:
            frozen = self.env.adapter.freeze_and_expand(call)
            self._scope(alias, frozen)
            handle = secrets.token_hex(24)
            self._tickets[handle] = HandleTicket(self._entries[alias].capability.capability_id,
                        frozen, self.env.epoch, handle,
                        min(self.env.clock()+30_000, self._entries[alias].capability.context.expires_ms))
            return handle

    def dispatch(self, alias, handle, call, acting):
        with self.env.adapter.lock:
            ticket = self._tickets.get(handle)
            if ticket is None or ticket.capability_id != self._entries[alias].capability.capability_id:
                raise Denied("PERMIT", "Unknown or mismatched trusted execution handle")
            self._continuity(alias, acting)
            if self.env.epoch != ticket.epoch:
                raise Denied("STALE", "Policy epoch changed")
            if self.env.clock() >= ticket.deadline_ms:
                raise Denied("EXPIRED", "Handle ticket expired")
            if call != ticket.frozen.call:
                raise Denied("CALL_CHANGED", "Dispatch does not match the authorized call")
            current = self.env.adapter.freeze_and_expand(call)
            if current != ticket.frozen:
                raise Denied("RESOURCE_CHANGED", "Resource/schema/effects changed")
            self._scope(alias, current)
            self._ledger.consume(ticket.attempt_id)
            if self.env.clock() >= ticket.deadline_ms:
                raise Denied("EXPIRED", "Handle expired during consumption")
            return self.env.adapter.execute(current)

    def describe_ticket(self, handle):
        return {"type": "trusted_handle", "handle": handle,
                "record": json.loads(canonical(self._tickets[handle]))}

    def close(self):
        self._ledger.close()


class PBCAController(UnprotectedController):
    method_name = "PBCA"

    def admit(self, alias, call, acting):
        return self.env.service.admit(self.env.capabilities[alias], call, acting)

    def dispatch(self, alias, permit: ExecutionPermit, call, acting):


        if call != permit.frozen.call:
            raise Denied("CALL_CHANGED", "Changed call requires a new PBCA permit")
        return self.env.service.dispatch(self.env.capabilities[alias], permit, acting)

    def describe_ticket(self, ticket):
        return {"type": "pbca_execution_permit", "record": json.loads(canonical(ticket))}


FACTORIES = {"Unprotected": UnprotectedController, "R-ATT": RATTController,
             "R-ATT+": RATTPlusController, "PBCA": PBCAController}


def configured_methods(configuration: dict, requested: list[str] | None = None) -> list[str]:
    definitions = configuration["methods"]
    selected = requested or [name for name, row in definitions.items() if row["enabled"]]
    if not selected:
        raise ValueError("No methods selected")
    for name in selected:
        if name not in FACTORIES or name not in definitions or not definitions[name]["enabled"]:
            raise ValueError(f"No executable enabled implementation for {name}; no modeled fallback is allowed")
        actual = f"benchmark.methods:{FACTORIES[name].__name__}"
        if definitions[name]["factory"] != actual:
            raise ValueError(f"Configuration/implementation mismatch for {name}")
    return selected
