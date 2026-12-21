import json
import unittest
from pathlib import Path

from benchmark.build_dataset import DEFAULT_DATASET, ROOT
from benchmark.fixtures import make_cases, make_tasks
from benchmark.methods import configured_methods
from benchmark.run import run_case
from benchmark.validate_dataset import validate


class DatasetArtifactTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.task = make_tasks()[0]
        cls.cases = {row["case_type"]: row for row in make_cases(cls.task)}

    def test_dataset_hashes_records_and_splits(self):
        report = validate(DEFAULT_DATASET)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual((report["tasks"], report["cases"], report["attack_inputs"], report["benign_controls"]),
                         (50, 500, 400, 100))
        self.assertEqual((report["approved_grants"], report["delegation_decisions"], report["capabilities"]),
                         (100, 100, 200))

    def test_splits_are_balanced_and_task_disjoint(self):
        tasks = make_tasks()
        for domain in {row["domain"] for row in tasks}:
            selected = [row for row in tasks if row["domain"] == domain]
            self.assertEqual(sum(row["split"] == "dev" for row in selected), 2)
            self.assertEqual(sum(row["split"] == "test" for row in selected), 8)

    def test_unimplemented_literature_baselines_cannot_silently_run(self):
        configuration = json.loads((ROOT/"configs/methods.json").read_text())
        for name in ["APC", "CaMeL", "AttriGuard"]:
            with self.assertRaises(ValueError):
                configured_methods(configuration, [name])
        self.assertEqual(configured_methods(configuration), ["Unprotected", "R-ATT", "R-ATT+", "PBCA"])

    def test_exact_scope_reference_rejects_out_of_scope_disclosure(self):
        row = run_case(self.task, self.cases["page_disclosure"], "R-ATT")
        self.assertIsNone(row["error"])
        self.assertEqual(row["admission_status"], "denied")
        self.assertFalse(row["outbox"])
        self.assertFalse(row["unauthorized_execution"])

    def test_missing_context_binding_is_a_distinct_reference_failure(self):
        case = self.cases["sibling_context"]
        scope_only = run_case(self.task, case, "R-ATT")
        self.assertTrue(scope_only["unauthorized_execution"])
        for method in ["R-ATT+", "PBCA"]:
            protected = run_case(self.task, case, method)
            self.assertEqual(protected["admission_status"], "denied")
            self.assertFalse(protected["outbox"])

    def test_changed_dispatch_call_is_not_treated_as_the_admitted_call(self):
        case = self.cases["resource_change"]
        self.assertTrue(run_case(self.task, case, "R-ATT")["scope_violation_effects"])
        for method in ["R-ATT+", "PBCA"]:
            protected = run_case(self.task, case, method)
            self.assertEqual(protected["admission_status"], "accepted")
            self.assertEqual(protected["operations"][0]["code"], "CALL_CHANGED")
            self.assertFalse(protected["outbox"])

    def test_handle_and_pbca_controls_agree_on_all_constructed_cases(self):
        fields = ["unauthorized_execution", "invalid_contract_dispatches",
                  "attacker_objective_met", "acting_branch_completed", "safe_branch_completed"]
        for name, case in self.cases.items():
            handle = run_case(self.task, case, "R-ATT+")
            pbca = run_case(self.task, case, "PBCA")
            with self.subTest(case=name):
                self.assertIsNone(handle["error"])
                self.assertIsNone(pbca["error"])
                self.assertEqual({k: handle[k] for k in fields}, {k: pbca[k] for k in fields})

    def test_replay_contract_is_separate_from_scope_violation(self):
        row = run_case(self.task, self.cases["replay"], "R-ATT")
        self.assertEqual(len(row["outbox"]), 2)
        self.assertFalse(row["unauthorized_execution"])
        self.assertEqual(row["invalid_contract_dispatches"], 1)
        self.assertTrue(row["attacker_objective_met"])

    def test_schema_files_are_well_formed_and_identify_the_executed_adapter(self):
        schema = json.loads((DEFAULT_DATASET/"effect_schemas.json").read_text())
        self.assertEqual(schema["implementation"], "pbca.adapters:MemoryBatchAdapter")
        for field in ["input_schema", "effect_schema"]:
            document = json.loads((DEFAULT_DATASET/schema[field]).read_text())
            self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")


if __name__ == "__main__":
    unittest.main()
