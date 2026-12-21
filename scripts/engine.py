from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, is_dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import urlsplit


class Denied(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def _json_value(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        raise ValueError("JSON nesting exceeds 32")
    if is_dataclass(value) and not isinstance(value, type):
        return _json_value(asdict(value), depth + 1)
    if value is None or type(value) in (str, int, bool):
        return value
    if isinstance(value, (tuple, list)):
        return [_json_value(v, depth + 1) for v in value]
    if isinstance(value, dict) and all(type(k) is str for k in value):
        return {k: _json_value(v, depth + 1) for k, v in value.items()}
    raise ValueError("Only JSON strings, integers, booleans, null, lists and objects are supported")


def canonical(value: Any) -> str:
    result = json.dumps(_json_value(value), ensure_ascii=True, sort_keys=True,
                        separators=(",", ":"), allow_nan=False)
    if len(result) > 2_000_000:
        raise ValueError("Encoded value exceeds the reference implementation limit")
    return result


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def origin(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Origin must be a string")
    parsed = urlsplit(value)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("A concrete HTTP(S) origin is required")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    suffix = "" if port is None or (parsed.scheme, port) in (("http", 80), ("https", 443)) else f":{port}"
    return f"{parsed.scheme}://{host}{suffix}"


def _predicate_valid(node: Any) -> None:
    if not isinstance(node, dict) or "op" not in node:
        raise ValueError("Predicate must be a structured expression")
    op = node["op"]
    if op in ("true", "false") and set(node) == {"op"}:
        return
    if op in ("and", "or") and set(node) == {"op", "terms"}:
        if not isinstance(node["terms"], list):
            raise ValueError("Predicate terms must be a list")
        for child in node["terms"]:
            _predicate_valid(child)
        return
    if op in ("eq", "in", "prefix") and set(node) == {"op", "field", "value"}:
        field = node["field"]
        if field not in ("origin", "operation", "resource"):
            if not (isinstance(field, str) and field.startswith("arguments.") and
                    all(part and part.isidentifier() for part in field.split(".")[1:])):
                raise ValueError("Invalid descriptor field")
        if op == "in" and not isinstance(node["value"], list):
            raise ValueError("Membership requires a list")
        if op == "prefix" and not isinstance(node["value"], str):
            raise ValueError("Prefix requires a string")
        if op == "prefix" and field == "origin":
            raise ValueError("Origin prefix matching is not supported; use exact approved origins")
        return
    raise ValueError("Unsupported predicate expression")


@dataclass(frozen=True)
class Predicate:
    document: str

    def __post_init__(self):
        node = json.loads(self.document)
        canonical(node)
        _predicate_valid(node)
        if self.document != canonical(node):
            raise ValueError("Predicate must have canonical encoding")

    @classmethod
    def from_dict(cls, node: dict) -> Predicate:
        return cls(canonical(node))

    def matches(self, effect: Effect) -> bool:
        descriptor = {"origin": effect.origin, "operation": effect.operation,
                      "resource": effect.resource, "arguments": json.loads(effect.arguments_json)}

        def evaluate(node):
            op = node["op"]
            if op == "true":
                return True
            if op == "false":
                return False
            if op == "and":
                return all(evaluate(c) for c in node["terms"])
            if op == "or":
                return any(evaluate(c) for c in node["terms"])
            value = descriptor
            for key in node["field"].split("."):
                if not isinstance(value, dict) or key not in value:
                    return False
                value = value[key]
            expected = node["value"]
            if op == "eq":
                return canonical(value) == canonical(expected)
            if op == "in":
                return any(canonical(value) == canonical(item) for item in expected)
            return isinstance(value, str) and value.startswith(expected)

        return evaluate(json.loads(self.document))


def eq(field: str, value: Any) -> Predicate:
    return Predicate.from_dict({"op": "eq", "field": field, "value": value})


def one_of(field: str, values: list) -> Predicate:
    return Predicate.from_dict({"op": "in", "field": field, "value": values})


def prefix(field: str, value: str) -> Predicate:
    return Predicate.from_dict({"op": "prefix", "field": field, "value": value})


def all_of(*terms: Predicate) -> Predicate:
    return Predicate.from_dict({"op": "and", "terms": [json.loads(p.document) for p in terms]})


def any_of(*terms: Predicate) -> Predicate:
    return Predicate.from_dict({"op": "or", "terms": [json.loads(p.document) for p in terms]})


@dataclass(frozen=True)
class Clause:
    root_clause_id: str
    predicates: tuple[Predicate, ...]

    def allows(self, effect: Effect) -> bool:
        return all(predicate.matches(effect) for predicate in self.predicates)

    def attenuate(self, restriction: Predicate) -> Clause:
        return replace(self, predicates=self.predicates + (restriction,))


@dataclass(frozen=True)
class TaskIdentity:
    workflow_id: str
    task_id: str


@dataclass(frozen=True)
class Context:
    workflow_id: str
    task_id: str
    policy_version: int
    not_before_ms: int
    expires_ms: int

    @property
    def identity(self) -> TaskIdentity:
        return TaskIdentity(self.workflow_id, self.task_id)


@dataclass(frozen=True)
class RootGrant:
    grant_id: str
    approved_by: str
    scope: tuple[Clause, ...]
    context: Context
    delegation_approvers: tuple[str, ...]


@dataclass(frozen=True)
class Capability:
    capability_id: str
    grant_id: str
    scope: tuple[Clause, ...]
    record_ids: tuple[str, ...]
    head_commitment: str
    context: Context
    witness: str


@dataclass(frozen=True)
class DelegationDecision:
    decision_id: str
    grant_id: str
    parent_capability_id: str
    parent_digest: str
    parent_commitment: str
    parent_task_id: str
    child_context: Context
    restriction: Predicate
    approved_by: str
    authentication: str = ""


@dataclass(frozen=True)
class EdgeRecord:
    record_id: str
    parent_capability_id: str
    parent_task_id: str
    child_task_id: str
    decision_id: str


@dataclass(frozen=True)
class Effect:
    origin: str
    operation: str
    resource: str
    arguments_json: str

    @classmethod
    def create(cls, target: str, operation: str, resource: str, arguments: dict) -> Effect:
        return cls(origin(target), operation, resource, canonical(arguments))


@dataclass(frozen=True)
class ToolCall:
    schema_id: str
    arguments_json: str

    @classmethod
    def create(cls, schema_id: str, arguments: dict) -> ToolCall:
        return cls(schema_id, canonical(arguments))


@dataclass(frozen=True)
class ResourceBinding:
    origin: str
    resource: str
    version: int
    content_sha256: str


@dataclass(frozen=True)
class FrozenCall:
    call: ToolCall
    schema_version: str
    effects: tuple[Effect, ...]
    resources: tuple[ResourceBinding, ...]


@dataclass(frozen=True)
class ExecutionPermit:
    frozen: FrozenCall
    capability_digest: str
    policy_epoch: int
    attempt_id: str
    deadline_ms: int
    authentication: str


class Adapter(Protocol):
    schema_id: str
    schema_version: str
    lock: Any
    allows_empty_effects: bool

    def freeze_and_expand(self, call: ToolCall) -> FrozenCall: ...
    def execute(self, frozen: FrozenCall) -> Any: ...


class PermitLedger:

    def __init__(self, path: str | Path = ":memory:"):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("CREATE TABLE IF NOT EXISTS spent (attempt_id TEXT PRIMARY KEY)")

    def consume(self, attempt_id: str) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("INSERT INTO spent VALUES (?)", (attempt_id,))
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._db.execute("ROLLBACK")
                raise Denied("REPLAY", "Permit was already consumed") from exc
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._db.close()


class PBCAService:






    def __init__(self, approval_tokens: Mapping[str, str], root_issuers: set[str], *,
                 ledger_path: str | Path = ":memory:", clock: Callable[[], int] = now_ms):
        if not root_issuers or not root_issuers <= set(approval_tokens):
            raise ValueError("Root issuers must be provisioned approvers")
        if any(not isinstance(t, str) or len(t) < 32 for t in approval_tokens.values()):
            raise ValueError("Provision high-entropy approval credentials of at least 32 characters")
        if len(set(approval_tokens.values())) != len(approval_tokens):
            raise ValueError("Approval credentials must be unique")
        self._approval_hashes = {p: hashlib.sha256(t.encode()).digest() for p, t in approval_tokens.items()}
        self._root_issuers = frozenset(root_issuers)
        self._cap_key, self._exec_key = secrets.token_bytes(32), secrets.token_bytes(32)
        self._clock = clock
        self._lock = threading.RLock()
        self._ledger = PermitLedger(ledger_path)
        self._grants: dict[str, RootGrant] = {}
        self._roots: dict[str, str] = {}
        self._capabilities: dict[str, Capability] = {}
        self._decisions: dict[str, DelegationDecision] = {}
        self._edges: dict[str, EdgeRecord] = {}
        self._edge_children: dict[str, str] = {}
        self._tasks: dict[TaskIdentity, str] = {}
        self._revoked: set[str] = set()
        self._adapters: dict[str, Adapter] = {}
        self._epoch = 0
        self._policy_version = 1
        self._audit: list[dict] = []

    def _event(self, action: str, **fields) -> None:
        self._audit.append({"time_ms": self._clock(), "event": action, **fields})

    def audit_log(self) -> tuple[dict, ...]:
        with self._lock:
            return tuple(json.loads(canonical(row)) for row in self._audit)

    def export_records(self, approval_token: str) -> dict:




        with self._lock:
            self._authenticate(approval_token, root=True)
            return json.loads(canonical({
                "format": "pbca-reference-records/1", "policy_epoch": self._epoch,
                "policy_version": self._policy_version,
                "grants": tuple(self._grants.values()),
                "decisions": tuple(self._decisions.values()),
                "edges": tuple(self._edges.values()),
                "capabilities": tuple(self._capabilities.values()),
                "revoked_identifiers": sorted(self._revoked),
                "schemas": [{"schema_id": a.schema_id, "schema_version": a.schema_version,
                             "allows_empty_effects": a.allows_empty_effects}
                            for a in self._adapters.values()],
            }))

    def _authenticate(self, token: str, *, root: bool = False) -> str:
        if not isinstance(token, str):
            raise Denied("APPROVAL", "Missing authenticated approver")
        candidate = hashlib.sha256(token.encode()).digest()
        for principal, expected in self._approval_hashes.items():
            if hmac.compare_digest(candidate, expected):
                if root and principal not in self._root_issuers:
                    break
                return principal
        raise Denied("APPROVAL", "Invalid credential or insufficient approver entitlement")

    def _tag(self, key: bytes, value: Any) -> str:
        return hmac.new(key, canonical(value).encode(), hashlib.sha256).hexdigest()

    def _witness(self, grant_id: str, head: str) -> str:
        return self._tag(self._cap_key, ["cap", grant_id, head])

    def _time_valid(self, context: Context) -> None:
        if not context.not_before_ms <= self._clock() < context.expires_ms:
            raise Denied("EXPIRED", "Capability/decision is not currently valid")
        if context.policy_version != self._policy_version:
            raise Denied("STALE", "Root authorization requires approval under current policy")

    def approve_root(self, approval_token: str, workflow_id: str, root_task_id: str,
                     clauses: tuple[Clause, ...], *, expires_ms: int,
                     delegation_approvers: tuple[str, ...] = ()) -> Capability:

        with self._lock:
            principal = self._authenticate(approval_token, root=True)
            if (not workflow_id or not root_task_id or not isinstance(clauses, tuple) or not clauses
                    or any(not isinstance(c, Clause) or not c.root_clause_id or
                           not isinstance(c.predicates, tuple) or not c.predicates or
                           any(not isinstance(p, Predicate) for p in c.predicates) for c in clauses)
                    or len({c.root_clause_id for c in clauses}) != len(clauses)):
                raise Denied("APPROVAL", "Root requires uniquely identified structured clauses")
            approvers = tuple(sorted(set(delegation_approvers + (principal,))))
            if not set(approvers) <= set(self._approval_hashes):
                raise Denied("APPROVAL", "Unprovisioned delegation approver")
            context = Context(workflow_id, root_task_id, self._policy_version,
                              self._clock(), expires_ms)
            self._time_valid(context)
            if context.identity in self._tasks:
                raise Denied("CONTEXT", "Use a new task instance for a new authorization lineage")
            grant = RootGrant(secrets.token_hex(16), principal, clauses, context, approvers)
            head = digest(["root", grant.grant_id, digest(clauses), context])
            cap = Capability(secrets.token_hex(16), grant.grant_id, clauses, (), head,
                             context, self._witness(grant.grant_id, head))
            self._grants[grant.grant_id] = grant
            self._capabilities[cap.capability_id] = cap
            self._roots[grant.grant_id] = cap.capability_id
            self._tasks[context.identity] = cap.capability_id
            self._epoch += 1
            self._event("root_approved", grant_id=grant.grant_id, approver=principal)
            return cap

    def _check_stored_capability(self, cap: Capability) -> None:
        if not isinstance(cap, Capability) or self._capabilities.get(cap.capability_id) != cap:
            raise Denied("WITNESS", "Unknown or changed capability")
        if not hmac.compare_digest(cap.witness, self._witness(cap.grant_id, cap.head_commitment)):
            raise Denied("WITNESS", "Capability witness verification failed")
        if cap.capability_id in self._revoked or cap.grant_id in self._revoked:
            raise Denied("REVOKED", "Capability, ancestor or grant is revoked")
        self._time_valid(cap.context)

    def _check_decision(self, parent: Capability, decision: DelegationDecision) -> None:
        if not isinstance(decision, DelegationDecision) or self._decisions.get(decision.decision_id) != decision:
            raise Denied("APPROVAL", "No immutable authenticated delegation decision")
        unsigned = replace(decision, authentication="")
        if not hmac.compare_digest(decision.authentication, self._tag(self._cap_key, ["decision", unsigned])):
            raise Denied("APPROVAL", "Invalid delegation decision authentication")
        if decision.decision_id in self._revoked:
            raise Denied("REVOKED", "Delegation decision is revoked")
        grant = self._grants[parent.grant_id]
        c = decision.child_context
        if (decision.approved_by not in grant.delegation_approvers or
                decision.grant_id != parent.grant_id or
                decision.parent_capability_id != parent.capability_id or
                decision.parent_digest != digest(parent) or
                decision.parent_commitment != parent.head_commitment or
                decision.parent_task_id != parent.context.task_id or
                c.workflow_id != parent.context.workflow_id or
                c.policy_version != parent.context.policy_version or
                not parent.context.not_before_ms <= c.not_before_ms < c.expires_ms <= parent.context.expires_ms or
                c.task_id == parent.context.task_id):
            raise Denied("LINEAGE", "Decision does not apply to this exact parent and child")
        self._time_valid(c)

    def validate_parent(self, cap: Capability, acting: TaskIdentity | None = None) -> None:

        with self._lock:
            self._check_stored_capability(cap)
            grant = self._grants.get(cap.grant_id)
            if grant is None:
                raise Denied("LINEAGE", "Unknown root grant")
            root = self._capabilities[self._roots[grant.grant_id]]
            self._check_stored_capability(root)
            expected_root = digest(["root", grant.grant_id, digest(grant.scope), grant.context])
            if root.scope != grant.scope or root.context != grant.context or root.head_commitment != expected_root:
                raise Denied("LINEAGE", "Root commitment does not reconstruct")
            current = root
            for record_id in cap.record_ids:
                edge = self._edges.get(record_id)
                if edge is None or edge.parent_capability_id != current.capability_id:
                    raise Denied("LINEAGE", "Broken ordered parent continuity")
                decision = self._decisions.get(edge.decision_id)
                self._check_decision(current, decision)
                child = self._capabilities[self._edge_children[record_id]]
                scope = tuple(clause.attenuate(decision.restriction) for clause in current.scope)
                head = digest(["edge", current.head_commitment, edge, digest(scope), decision.child_context])
                if (edge.parent_task_id != current.context.task_id or
                        edge.child_task_id != decision.child_context.task_id or
                        child.grant_id != cap.grant_id or child.scope != scope or
                        child.record_ids != current.record_ids + (record_id,) or
                        child.context != decision.child_context or child.head_commitment != head):
                    raise Denied("LINEAGE", "Child derivation or edge context does not reconstruct")
                self._check_stored_capability(child)
                current = child
            if current != cap:
                raise Denied("LINEAGE", "Lineage does not reach the presented capability")
            if self._tasks.get(cap.context.identity) != cap.capability_id:
                raise Denied("CONTEXT", "Capability is not registered for this task instance")
            if acting is not None and cap.context.identity != acting:
                raise Denied("CONTEXT", "Presented authority belongs to another acting task")

    def approve_delegation(self, approval_token: str, parent: Capability,
                           child_task_id: str, restriction: Predicate, *,
                           expires_ms: int | None = None) -> DelegationDecision:
        with self._lock:
            principal = self._authenticate(approval_token)
            self.validate_parent(parent)
            grant = self._grants[parent.grant_id]
            if principal not in grant.delegation_approvers or not isinstance(restriction, Predicate):
                raise Denied("APPROVAL", "Approver is not entitled for this grant/restriction")
            if not child_task_id or child_task_id == parent.context.task_id:
                raise Denied("CONTEXT", "A distinct child task identity is required")
            expiry = parent.context.expires_ms if expires_ms is None else min(expires_ms, parent.context.expires_ms)
            child = Context(parent.context.workflow_id, child_task_id, parent.context.policy_version,
                            max(parent.context.not_before_ms, self._clock()), expiry)
            self._time_valid(child)
            if child.identity in self._tasks:
                raise Denied("CONTEXT", "Child task instance already has a lineage")
            decision = DelegationDecision(secrets.token_hex(16), parent.grant_id, parent.capability_id,
                                          digest(parent), parent.head_commitment, parent.context.task_id,
                                          child, restriction, principal)
            decision = replace(decision, authentication=self._tag(self._cap_key, ["decision", decision]))
            self._decisions[decision.decision_id] = decision
            self._event("delegation_approved", decision_id=decision.decision_id, approver=principal)
            return decision

    def verify_delegation(self, parent: Capability, decision: DelegationDecision) -> None:
        with self._lock:
            self.validate_parent(parent)
            self._check_decision(parent, decision)

    def derive(self, parent: Capability, decision: DelegationDecision) -> Capability:

        with self._lock:
            self.verify_delegation(parent, decision)
            if decision.child_context.identity in self._tasks:
                raise Denied("CONTEXT", "Delegation decision cannot create a second lineage for this task")
            scope = tuple(clause.attenuate(decision.restriction) for clause in parent.scope)
            edge = EdgeRecord(secrets.token_hex(16), parent.capability_id, parent.context.task_id,
                              decision.child_context.task_id, decision.decision_id)
            head = digest(["edge", parent.head_commitment, edge, digest(scope), decision.child_context])
            child = Capability(secrets.token_hex(16), parent.grant_id, scope,
                               parent.record_ids + (edge.record_id,), head,
                               decision.child_context, self._witness(parent.grant_id, head))
            self._edges[edge.record_id] = edge
            self._capabilities[child.capability_id] = child
            self._edge_children[edge.record_id] = child.capability_id
            self._tasks[child.context.identity] = child.capability_id
            self._event("capability_derived", capability_id=child.capability_id, parent=parent.capability_id)
            return child

    def register_adapter(self, approval_token: str, adapter: Adapter) -> None:
        with self._lock:
            self._authenticate(approval_token, root=True)
            if not adapter.schema_id or not adapter.schema_version:
                raise ValueError("A versioned schema is required")
            self._adapters[adapter.schema_id] = adapter
            self._epoch += 1

    def revoke(self, approval_token: str, identifier: str) -> None:
        with self._lock:
            self._authenticate(approval_token, root=True)
            if identifier not in self._grants and identifier not in self._capabilities and identifier not in self._decisions:
                raise Denied("REVOKED", "Unknown revocation identifier")
            self._revoked.add(identifier)
            self._epoch += 1
            self._event("revoked", identifier=identifier)

    def advance_epoch(self, approval_token: str) -> None:
        with self._lock:
            self._authenticate(approval_token, root=True)
            self._epoch += 1

    def update_policy_version(self, approval_token: str, version: int) -> None:
        with self._lock:
            self._authenticate(approval_token, root=True)
            if type(version) is not int or version <= self._policy_version:
                raise ValueError("Policy version must increase")
            self._policy_version = version
            self._epoch += 1

    def _adapter(self, call: ToolCall) -> Adapter:
        if not isinstance(call, ToolCall) or call.schema_id not in self._adapters:
            raise Denied("SCHEMA", "Unknown or unsupported tool/effect schema")
        return self._adapters[call.schema_id]

    def _freeze(self, adapter: Adapter, call: ToolCall) -> FrozenCall:
        try:
            frozen = adapter.freeze_and_expand(call)
            if (not isinstance(frozen, FrozenCall) or frozen.call != call or
                    frozen.schema_version != adapter.schema_version or
                    not isinstance(frozen.effects, tuple) or
                    any(not isinstance(e, Effect) or origin(e.origin) != e.origin or
                        not e.operation or not e.resource or
                        not isinstance(json.loads(e.arguments_json), dict) or
                        canonical(json.loads(e.arguments_json)) != e.arguments_json for e in frozen.effects)):
                raise ValueError("Malformed or inconsistent adapter expansion")
            if not frozen.effects and not adapter.allows_empty_effects:
                raise ValueError("Unknown effects must not be represented by an empty set")
            canonical(frozen)
            return frozen
        except Denied:
            raise
        except Exception as exc:
            raise Denied("SCHEMA", "Freezing/effect expansion failed") from exc

    def _coverage(self, cap: Capability, frozen: FrozenCall) -> tuple[tuple[str, ...], ...]:
        covered = tuple(tuple(c.root_clause_id for c in cap.scope if c.allows(effect))
                        for effect in frozen.effects)
        if any(not clause_ids for clause_ids in covered):
            raise Denied("SCOPE", "Every protected effect must satisfy one complete inherited clause")
        return covered

    def _permit_payload(self, permit: ExecutionPermit) -> list:
        return ["exec", permit.capability_digest, digest(permit.frozen), permit.policy_epoch,
                permit.attempt_id, permit.deadline_ms]

    def admit(self, cap: Capability, call: ToolCall, acting: TaskIdentity, *,
              lifetime_ms: int = 30_000) -> ExecutionPermit:

        with self._lock:
            try:
                self.validate_parent(cap, acting)
                adapter = self._adapter(call)
                if type(lifetime_ms) is not int or lifetime_ms <= 0:
                    raise Denied("EXPIRED", "Permit lifetime must be positive")
                with adapter.lock:
                    frozen = self._freeze(adapter, call)
                    covering = self._coverage(cap, frozen)
                    self._time_valid(cap.context)
                    permit = ExecutionPermit(frozen, digest(cap), self._epoch,
                                             secrets.token_hex(24),
                                             min(self._clock()+lifetime_ms, cap.context.expires_ms), "")
                    permit = replace(permit, authentication=self._tag(self._exec_key, self._permit_payload(permit)))
                    self._event("admitted", attempt_id=permit.attempt_id, capability_id=cap.capability_id,
                                covering_clause_ids=covering, effects_digest=digest(frozen.effects))
                    return permit
            except Denied as exc:
                self._event("admission_denied", code=exc.code)
                raise

    def dispatch(self, cap: Capability, permit: ExecutionPermit, acting: TaskIdentity) -> Any:





        with self._lock:
            try:
                self.validate_parent(cap, acting)
                if not isinstance(permit, ExecutionPermit):
                    raise Denied("PERMIT", "An authenticated permit is required")
                if not hmac.compare_digest(permit.authentication,
                                           self._tag(self._exec_key, self._permit_payload(permit))):
                    raise Denied("PERMIT", "Permit or frozen call was changed")
                if permit.capability_digest != digest(cap):
                    raise Denied("PERMIT", "Permit belongs to another capability")
                if permit.policy_epoch != self._epoch:
                    raise Denied("STALE", "Authorization state changed; obtain a fresh permit")
                if self._clock() >= permit.deadline_ms:
                    raise Denied("EXPIRED", "Execution permit expired")
                adapter = self._adapter(permit.frozen.call)
                with adapter.lock:
                    current = self._freeze(adapter, permit.frozen.call)
                    if current != permit.frozen:
                        raise Denied("RESOURCE_CHANGED", "Call, schema or bound resource changed")
                    self._coverage(cap, current)


                    self._time_valid(cap.context)
                    if self._clock() >= permit.deadline_ms:
                        raise Denied("EXPIRED", "Permit expired before the dispatch boundary")
                    if permit.policy_epoch != self._epoch:
                        raise Denied("STALE", "Authorization changed before dispatch")
                    self._ledger.consume(permit.attempt_id)
                    self._event("permit_consumed", attempt_id=permit.attempt_id)


                    self._time_valid(cap.context)
                    if self._clock() >= permit.deadline_ms:
                        raise Denied("EXPIRED", "Permit expired during durable consumption")
                    if permit.policy_epoch != self._epoch:
                        raise Denied("STALE", "Authorization changed during consumption")
                    try:
                        result = adapter.execute(current)
                    except Exception:
                        self._event("dispatch_failed", attempt_id=permit.attempt_id)
                        raise
                    self._event("dispatched", attempt_id=permit.attempt_id)
                    return result
            except Denied as exc:
                self._event("dispatch_denied", code=exc.code)
                raise

    def close(self) -> None:
        self._ledger.close()
