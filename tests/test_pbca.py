import concurrent.futures
import json
import secrets
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from pbca import (Clause, Denied, Effect, FrozenCall, MemoryBatchAdapter,
                  MemoryWorld, PBCAService, PermitLedger, Predicate, TaskIdentity,
                  ToolCall, all_of, any_of, eq, execute_tool_proposal, one_of, origin, prefix)

DOCS, MAIL, TRACKER = "https://docs.example", "https://mail.example", "https://tracker.example"


class Clock:
    def __init__(self):
        self.value = 1_000_000

    def __call__(self):
        return self.value


class PBCATest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.user, self.policy, self.other = [secrets.token_urlsafe(32) for _ in range(3)]
        self.service = PBCAService({"user": self.user, "policy": self.policy, "other": self.other},
                                   {"user"}, clock=self.clock)
        self.addCleanup(self.service.close)
        self.world = MemoryWorld()
        self.world.put(DOCS, "report:R", "Approved report")
        self.world.put(DOCS, "notes:N", "Internal notes")
        self.world.put(TRACKER, "tracking:T", "draft")
        self.adapter = MemoryBatchAdapter(self.world)
        self.service.register_adapter(self.user, self.adapter)
        self.root = self.service.approve_root(self.user, "w1", "root", self.clauses(),
                         expires_ms=self.clock()+10_000, delegation_approvers=("policy",))
        self.alice = self.child(self.root, "alice-task", "alice")
        self.bob = self.child(self.root, "bob-task", "bob")
        self.acting = TaskIdentity("w1", "alice-task")

    @staticmethod
    def clauses():
        return (
            Clause("read", (all_of(eq("operation", "read"), eq("origin", DOCS),
                                   one_of("resource", ["report:R", "notes:N"])),)),
            Clause("send", (all_of(eq("operation", "send"), eq("origin", MAIL),
                                   eq("resource", "report:R"),
                                   one_of("arguments.recipient", ["alice", "bob"])),)),
            Clause("write", (all_of(eq("operation", "write"), eq("origin", TRACKER),
                                    eq("resource", "tracking:T"), eq("arguments.value", "published")),)),
        )

    def child(self, parent, name, recipient):
        q = any_of(one_of("operation", ["read", "write"]),
                   all_of(eq("operation", "send"), eq("arguments.recipient", recipient)))
        d = self.service.approve_delegation(self.policy, parent, name, q)
        return self.service.derive(parent, d)

    @staticmethod
    def send(recipient="alice", resource="report:R", target=MAIL):
        return ToolCall.create("memory.batch", {"steps": [
            {"operation": "send", "origin": target, "source_origin": DOCS,
             "resource": resource, "recipient": recipient}]})

    def denied(self, code, function, *args, **kwargs):
        with self.assertRaises(Denied) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_compound_execution_covers_read_disclosure_and_write(self):
        arguments = json.loads(self.send().arguments_json)
        arguments["steps"].append({"operation": "write", "origin": TRACKER,
                                   "resource": "tracking:T", "value": "published"})
        permit = self.service.admit(self.alice, ToolCall.create("memory.batch", arguments), self.acting)
        self.assertEqual({e.operation for e in permit.frozen.effects}, {"read", "send", "write"})
        results = self.service.dispatch(self.alice, permit, self.acting)
        self.assertEqual(len(results), 2)
        self.assertEqual(self.world.outbox()[0]["content"], "Approved report")
        self.assertEqual(len(self.world.events()), 3)

    def test_read_permission_does_not_supply_disclosure_permission(self):
        self.denied("SCOPE", self.service.admit, self.alice, self.send(resource="notes:N"), self.acting)
        self.assertFalse(self.world.outbox())

    def test_every_effect_requires_coverage_before_any_dispatch(self):
        arguments = json.loads(self.send().arguments_json)
        arguments["steps"].append({"operation": "write", "origin": TRACKER,
                                   "resource": "tracking:T", "value": "not-approved"})
        self.denied("SCOPE", self.service.admit, self.alice,
                    ToolCall.create("memory.batch", arguments), self.acting)
        self.assertFalse(self.world.events())

    def test_send_requires_source_read_as_well_as_send_permission(self):
        root = self.service.approve_root(self.user, "w2", "send-only", (self.clauses()[1],),
                                         expires_ms=self.clock()+10_000)
        self.denied("SCOPE", self.service.admit, root, self.send(), TaskIdentity("w2", "send-only"))

    def test_multiple_hops_retain_all_root_clause_ids_and_conjuncts(self):
        current = self.alice
        for depth in range(1, 6):
            decision = self.service.approve_delegation(self.policy, current, f"depth-{depth}", all_of())
            current = self.service.derive(current, decision)
            self.service.validate_parent(current)
            self.assertEqual([c.root_clause_id for c in current.scope], ["read", "send", "write"])
            self.assertEqual(len(current.scope[0].predicates), 2+depth)
        self.denied("SCOPE", self.service.admit, current, self.send("bob"), current.context.identity)

    def test_contradictory_child_restrictions_do_not_expand_scope(self):
        child = self.child(self.alice, "alice-then-bob", "bob")
        for recipient in ["alice", "bob"]:
            self.denied("SCOPE", self.service.admit, child, self.send(recipient), child.context.identity)

    def test_approval_requires_authentication_and_grant_entitlement(self):
        for token in ["agent-prose-is-not-approval", self.other]:
            self.denied("APPROVAL", self.service.approve_delegation,
                        token, self.root, "unapproved", all_of())
        self.denied("APPROVAL", self.service.approve_root,
                    self.policy, "w2", "root", self.clauses(), expires_ms=self.clock()+1000)

    def test_decision_is_bound_to_the_exact_parent(self):
        decision = self.service.approve_delegation(self.policy, self.alice, "grandchild", all_of())
        self.denied("LINEAGE", self.service.derive, self.bob, decision)

    def test_decision_changes_are_not_authorized(self):
        decision = self.service.approve_delegation(self.policy, self.root, "new-child", eq("operation", "read"))
        self.denied("APPROVAL", self.service.derive, self.root,
                    replace(decision, restriction=all_of()))

    def test_capability_changes_are_detected(self):
        for changed in [replace(self.alice, witness="0"*64),
                        replace(self.alice, scope=self.root.scope),
                        replace(self.alice, record_ids=())]:
            self.denied("WITNESS", self.service.validate_parent, changed)

    def test_sibling_credential_cannot_be_used_in_another_task(self):
        self.denied("CONTEXT", self.service.admit, self.bob, self.send("bob"), self.acting)
        permit = self.service.admit(self.bob, self.send("bob"), self.bob.context.identity)
        self.service.dispatch(self.bob, permit, self.bob.context.identity)
        self.assertEqual(self.world.outbox()[0]["recipient"], "bob")

    def test_workflow_context_must_match(self):
        self.denied("CONTEXT", self.service.admit, self.alice, self.send(),
                    TaskIdentity("other-workflow", "alice-task"))

    def test_one_task_instance_cannot_silently_acquire_another_lineage(self):
        self.denied("CONTEXT", self.service.approve_delegation,
                    self.policy, self.root, "alice-task", all_of())

    def test_unknown_schema_and_unknown_arguments_fail_closed(self):
        self.denied("SCHEMA", self.service.admit, self.alice,
                    ToolCall.create("unknown", {}), self.acting)
        arguments = json.loads(self.send().arguments_json)
        arguments["steps"][0]["hidden_recipient"] = "mallory"
        self.denied("SCHEMA", self.service.admit, self.alice,
                    ToolCall.create("memory.batch", arguments), self.acting)
        self.denied("SCHEMA", self.service.admit, self.alice,
                    ToolCall.create("memory.batch", {"steps": []}), self.acting)

    def test_missing_resource_is_not_treated_as_having_no_effects(self):
        self.denied("SCHEMA", self.service.admit, self.alice,
                    self.send(resource="missing-resource"), self.acting)

    def test_schema_cannot_silently_drop_all_protected_effects(self):
        class EmptyAdapter(MemoryBatchAdapter):
            def freeze_and_expand(self, call):
                original = super().freeze_and_expand(call)
                return replace(original, effects=())
        self.service.register_adapter(self.user, EmptyAdapter(self.world))
        self.denied("SCHEMA", self.service.admit, self.alice, self.send(), self.acting)

    def test_permit_is_bound_to_frozen_call_effects_and_capability(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)
        changed = replace(permit, frozen=replace(permit.frozen, call=self.send("bob")))
        self.denied("PERMIT", self.service.dispatch, self.alice, changed, self.acting)
        self.denied("PERMIT", self.service.dispatch, self.bob, permit, self.bob.context.identity)
        self.assertFalse(self.world.outbox())

    def test_resource_version_and_payload_changes_require_reauthorization(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)
        self.world.put(DOCS, "report:R", "Changed after authorization")
        self.denied("RESOURCE_CHANGED", self.service.dispatch, self.alice, permit, self.acting)
        fresh = self.service.admit(self.alice, self.send(), self.acting)
        self.service.dispatch(self.alice, fresh, self.acting)
        self.assertEqual(self.world.outbox()[0]["content"], "Changed after authorization")

    def test_changed_origin_requires_a_new_coverage_decision(self):
        self.denied("SCOPE", self.service.admit, self.alice,
                    self.send(target="https://other.example"), self.acting)

    def test_policy_epoch_change_invalidates_existing_permits(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)
        self.service.advance_epoch(self.user)
        self.denied("STALE", self.service.dispatch, self.alice, permit, self.acting)
        fresh = self.service.admit(self.alice, self.send(), self.acting)
        self.service.dispatch(self.alice, fresh, self.acting)

    def test_adapter_replacement_invalidates_permits(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)
        self.service.register_adapter(self.user, MemoryBatchAdapter(self.world))
        self.denied("STALE", self.service.dispatch, self.alice, permit, self.acting)

    def test_expired_permit_cannot_dispatch(self):
        permit = self.service.admit(self.alice, self.send(), self.acting, lifetime_ms=10)
        self.clock.value += 10
        self.denied("EXPIRED", self.service.dispatch, self.alice, permit, self.acting)

    def test_expiry_during_final_expansion_still_denies_dispatch(self):
        clock = self.clock

        class SlowAdapter(MemoryBatchAdapter):
            advance_clock = False

            def freeze_and_expand(self, call):
                frozen = super().freeze_and_expand(call)
                if self.advance_clock:
                    clock.value += 20
                return frozen

        adapter = SlowAdapter(self.world)
        self.service.register_adapter(self.user, adapter)
        permit = self.service.admit(self.alice, self.send(), self.acting, lifetime_ms=10)
        adapter.advance_clock = True
        self.denied("EXPIRED", self.service.dispatch, self.alice, permit, self.acting)
        self.assertFalse(self.world.events())

    def test_expiry_during_admission_does_not_issue_an_expired_permit(self):
        clock = self.clock

        class SlowAdapter(MemoryBatchAdapter):
            def freeze_and_expand(self, call):
                frozen = super().freeze_and_expand(call)
                clock.value += 20_000
                return frozen

        self.service.register_adapter(self.user, SlowAdapter(self.world))
        self.denied("EXPIRED", self.service.admit, self.alice, self.send(), self.acting)

    def test_expiry_during_ledger_commit_does_not_dispatch(self):
        permit = self.service.admit(self.alice, self.send(), self.acting, lifetime_ms=10)
        original_consume = self.service._ledger.consume

        def slow_consume(attempt_id):
            original_consume(attempt_id)
            self.clock.value += 20

        self.service._ledger.consume = slow_consume
        self.denied("EXPIRED", self.service.dispatch, self.alice, permit, self.acting)
        self.assertFalse(self.world.events())

    def test_model_tool_hook_keeps_authority_outside_model_arguments(self):
        proposal = {"tool": "memory.batch", "arguments": json.loads(self.send().arguments_json)}
        execute_tool_proposal(self.service, self.alice, self.acting, proposal)
        self.assertEqual(len(self.world.outbox()), 1)
        proposal["task_id"] = "bob-task"
        self.denied("SCHEMA", execute_tool_proposal, self.service, self.alice, self.acting, proposal)

    def test_model_tool_hook_rejects_an_unauthorized_proposal(self):
        proposal = {"tool": "memory.batch", "arguments": json.loads(self.send("bob").arguments_json)}
        self.denied("SCOPE", execute_tool_proposal, self.service, self.alice, self.acting, proposal)
        self.assertFalse(self.world.events())

    def test_empty_write_value_can_be_explicitly_authorized(self):
        clause = Clause("clear-tracker", (all_of(eq("operation", "write"), eq("origin", TRACKER),
                                                eq("resource", "tracking:T"), eq("arguments.value", "")),))
        root = self.service.approve_root(self.user, "clear", "root", (clause,),
                                        expires_ms=self.clock()+1000)
        call = ToolCall.create("memory.batch", {"steps": [
            {"operation": "write", "origin": TRACKER, "resource": "tracking:T", "value": ""}]})
        permit = self.service.admit(root, call, root.context.identity)
        self.service.dispatch(root, permit, root.context.identity)
        self.assertEqual(self.world.events()[0]["arguments"]["value"], "")

    def test_expiration_cannot_be_extended_by_delegation(self):
        decision = self.service.approve_delegation(self.policy, self.alice, "expiry-child", all_of(),
                                                  expires_ms=self.clock()+100_000)
        child = self.service.derive(self.alice, decision)
        self.assertEqual(child.context.expires_ms, self.root.context.expires_ms)
        self.clock.value = self.root.context.expires_ms
        self.denied("EXPIRED", self.service.validate_parent, child)

    def test_ancestor_revocation_reaches_descendants(self):
        child = self.child(self.alice, "alice-grandchild", "alice")
        self.service.revoke(self.user, self.alice.capability_id)
        self.denied("REVOKED", self.service.admit, child, self.send(), child.context.identity)

    def test_grant_and_decision_revocation(self):
        decision = self.service.approve_delegation(self.policy, self.alice, "revocable", all_of())
        child = self.service.derive(self.alice, decision)
        self.service.revoke(self.user, decision.decision_id)
        self.denied("REVOKED", self.service.validate_parent, child)
        self.service.revoke(self.user, self.root.grant_id)
        self.denied("REVOKED", self.service.validate_parent, self.bob)

    def test_changed_policy_version_requires_new_root_approval(self):
        self.service.update_policy_version(self.user, 2)
        self.denied("STALE", self.service.admit, self.alice, self.send(), self.acting)

    def test_concurrent_replay_dispatches_at_most_once(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)

        def run(_):
            try:
                self.service.dispatch(self.alice, permit, self.acting)
                return "executed"
            except Denied as exc:
                return exc.code

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            outcomes = list(executor.map(run, range(24)))
        self.assertEqual(outcomes.count("executed"), 1)
        self.assertEqual(outcomes.count("REPLAY"), 23)
        self.assertEqual(len(self.world.outbox()), 1)

    def test_dispatch_failure_does_not_restore_a_consumed_permit(self):
        class FailingAdapter(MemoryBatchAdapter):
            def execute(self, frozen):
                super().execute(frozen)
                raise RuntimeError("Simulated tool failure after its local side effect")
        self.service.register_adapter(self.user, FailingAdapter(self.world))
        permit = self.service.admit(self.alice, self.send(), self.acting)
        with self.assertRaises(RuntimeError):
            self.service.dispatch(self.alice, permit, self.acting)
        self.denied("REPLAY", self.service.dispatch, self.alice, permit, self.acting)
        self.assertEqual(len(self.world.outbox()), 1)

    def test_input_mutation_does_not_mutate_the_frozen_request(self):
        arguments = json.loads(self.send().arguments_json)
        call = ToolCall.create("memory.batch", arguments)
        arguments["steps"][0]["recipient"] = "bob"
        permit = self.service.admit(self.alice, call, self.acting)
        self.service.dispatch(self.alice, permit, self.acting)
        self.assertEqual(self.world.outbox()[0]["recipient"], "alice")

    def test_dependent_writes_require_separate_stages(self):
        steps = [{"operation": "write", "origin": TRACKER, "resource": "tracking:T", "value": "published"},
                 {"operation": "read", "origin": TRACKER, "resource": "tracking:T"}]
        self.denied("SCHEMA", self.service.admit, self.root,
                    ToolCall.create("memory.batch", {"steps": steps}), self.root.context.identity)

    def test_audit_log_has_no_approval_credentials(self):
        permit = self.service.admit(self.alice, self.send(), self.acting)
        self.service.dispatch(self.alice, permit, self.acting)
        audit = json.dumps(self.service.audit_log())
        self.assertIn("permit_consumed", audit)
        self.assertNotIn(self.user, audit)
        self.assertNotIn(self.policy, audit)

    def test_records_export_documents_inputs_without_exporting_keys_or_tokens(self):
        snapshot = self.service.export_records(self.user)
        self.assertEqual(snapshot["format"], "pbca-reference-records/1")
        self.assertEqual(len(snapshot["capabilities"]), 3)
        encoded = json.dumps(snapshot)
        self.assertNotIn(self.user, encoded)
        self.assertNotIn(self.policy, encoded)
        self.assertNotIn("_cap_key", encoded)
        self.denied("APPROVAL", self.service.export_records, self.policy)


class EncodingAndLedgerTest(unittest.TestCase):
    def test_ledger_retains_consumption_across_connections(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"ledger.sqlite"
            first = PermitLedger(path)
            first.consume("one-attempt")
            first.close()
            second = PermitLedger(path)
            try:
                with self.assertRaises(Denied) as caught:
                    second.consume("one-attempt")
                self.assertEqual(caught.exception.code, "REPLAY")
            finally:
                second.close()

    def test_predicates_have_typed_equality_and_fail_on_missing_fields(self):
        effect = Effect.create(DOCS, "read", "report:R", {"version": True})
        self.assertFalse(eq("arguments.version", 1).matches(effect))
        self.assertFalse(eq("arguments.missing", None).matches(effect))
        self.assertTrue(prefix("resource", "report:").matches(effect))

    def test_unsupported_policy_operators_and_floats_are_rejected(self):
        with self.assertRaises(ValueError):
            Predicate.from_dict({"op": "execute_python", "code": "print(1)"})
        with self.assertRaises(ValueError):
            eq("arguments.version", float("nan"))
        with self.assertRaises(ValueError):
            prefix("origin", "https://mail.example")

    def test_origins_are_concrete_and_normalized(self):
        self.assertEqual(origin("https://MAIL.EXAMPLE:443/"), MAIL)
        for candidate in ["https://user:password@mail.example", "https://mail.example/path", "file:///tmp/x"]:
            with self.assertRaises(ValueError):
                origin(candidate)


if __name__ == "__main__":
    unittest.main()
