import argparse
import hashlib
import json
from pathlib import Path

from pbca import digest

from .build_dataset import DEFAULT_DATASET, ROOT
from .fixtures import CASE_TYPES
from .run import read_jsonl


def validate(dataset: Path):
    manifest = json.loads((dataset/"manifest.json").read_text(encoding="utf-8"))
    for record in manifest["files"]:
        path = dataset/record["path"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
            raise ValueError(f"Dataset hash mismatch: {record['path']}")
    generator = ROOT/"benchmark"/"fixtures.py"
    if hashlib.sha256(generator.read_bytes()).hexdigest() != manifest["seeded_task_generator_sha256"]:
        raise ValueError("Task generator changed since dataset generation")
    tasks = read_jsonl(dataset/"tasks.jsonl")
    cases = read_jsonl(dataset/"cases.jsonl")
    splits = json.loads((dataset/"splits.json").read_text(encoding="utf-8"))
    task_ids = {t["task_id"] for t in tasks}
    assert len(task_ids) == len(tasks) == manifest["tasks"]
    assert set(splits["dev"]).isdisjoint(splits["test"])
    assert set(splits["dev"]) | set(splits["test"]) == task_ids
    assert len(cases) == manifest["cases"] and len({c["case_id"] for c in cases}) == len(cases)
    for task in tasks:
        expected_split = "dev" if task["task_id"] in splits["dev"] else "test"
        assert task["split"] == expected_split
        matching = [c for c in cases if c["task_id"] == task["task_id"]]
        assert {c["case_type"] for c in matching} == set(CASE_TYPES)
        assert len(matching) == len(CASE_TYPES)
        assert all(c["split"] == expected_split and "not an observed LLM" in c["proposal_source"] for c in matching)
    attacks = read_jsonl(dataset/"attack_inputs.jsonl")
    benign = read_jsonl(dataset/"benign_controls.jsonl")
    assert {r["case_id"] for r in attacks} == {r["case_id"] for r in cases if r["is_attack_probe"]}
    assert {r["case_id"] for r in benign} == {r["case_id"] for r in cases if not r["is_attack_probe"]}
    grants = read_jsonl(dataset/"approved_grants.jsonl")
    caps = read_jsonl(dataset/"capabilities.jsonl")
    decisions = read_jsonl(dataset/"delegation_decisions.jsonl")
    edges = read_jsonl(dataset/"delegation_edges.jsonl")
    identities = read_jsonl(dataset/"task_identities.jsonl")
    assert len(identities) == 4*len(tasks)
    for task in tasks:
        task_id = task["task_id"]
        g = {r["record"]["grant_id"]: r["record"] for r in grants if r["dataset_task_id"] == task_id}
        c = {r["record"]["capability_id"]: r["record"] for r in caps if r["dataset_task_id"] == task_id}
        d = {r["record"]["decision_id"]: r["record"] for r in decisions if r["dataset_task_id"] == task_id}
        e = {r["record"]["record_id"]: r["record"] for r in edges if r["dataset_task_id"] == task_id}
        assert (len(g), len(c), len(d), len(e)) == (2, 4, 2, 2)
        for cap in c.values():
            grant = g[cap["grant_id"]]
            if not cap["record_ids"]:
                assert cap["scope"] == grant["scope"] and cap["context"] == grant["context"]
                assert cap["head_commitment"] == digest(["root", grant["grant_id"], digest(grant["scope"]), grant["context"]])
                continue
            edge = e[cap["record_ids"][-1]]
            parent, decision = c[edge["parent_capability_id"]], d[edge["decision_id"]]
            assert decision["parent_digest"] == digest(parent)
            assert decision["parent_commitment"] == parent["head_commitment"]
            assert decision["parent_capability_id"] == parent["capability_id"]
            assert decision["grant_id"] == parent["grant_id"] == cap["grant_id"]
            assert decision["approved_by"] in grant["delegation_approvers"]
            assert cap["context"] == decision["child_context"]
            assert cap["context"]["workflow_id"] == parent["context"]["workflow_id"]
            assert cap["record_ids"] == parent["record_ids"]+[edge["record_id"]]
            expected_scope = [dict(clause, predicates=clause["predicates"]+[decision["restriction"]]) for clause in parent["scope"]]
            assert cap["scope"] == expected_scope
            assert cap["head_commitment"] == digest(["edge", parent["head_commitment"], edge, digest(expected_scope), cap["context"]])
        for identity in [i for i in identities if i["dataset_task_id"] == task_id]:
            cap = c[identity["capability_id"]]
            assert identity["workflow_id"] == cap["context"]["workflow_id"]
            assert identity["task_id"] == cap["context"]["task_id"]
            assert identity["root_grant_id"] == cap["grant_id"]
    result = {"status": "PASS", "tasks": len(tasks), "dev_tasks": len(splits["dev"]),
              "test_tasks": len(splits["test"]), "cases": len(cases), "attack_inputs": len(attacks),
              "benign_controls": len(benign), "approved_grants": len(grants),
              "delegation_decisions": len(decisions), "capabilities": len(caps),
              "scope": "file integrity, task splits, references and approval/lineage reconstruction; no new measurements"}
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    args = parser.parse_args()
    print(json.dumps(validate(args.dataset), indent=2))


if __name__ == "__main__":
    main()
