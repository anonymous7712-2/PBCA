# PBCA
PBCA: Provenance-Bound Capability Attenuation against Authority Laundering in Multi-Agent Web Workflows

Python implementation of Provenance-Bound Capability Attenuation for delegated Web-agent authorization. 
## Quick start

Python 3.11 or newer. Runtime and verification use the standard library.

```bash
python demo.py
python -m benchmark.validate_dataset
python -m unittest discover -s tests -v
python -m benchmark.run --config configs/diagnostic.json --output artifacts/my-run
python scripts/verify_release.py --output artifacts/my-verification
```


## Repository

| Path | Content |
|---|---|
| `script/engine.py` | Trusted approvals, clause-preserving derivation, witnesses, lineage verification, effect admission and permit consumption |
| `script/adapters.py` | Executable local read/send/write tools with resource-version binding |
| `script/integration.py` | Model-independent tool-proposal boundary |
| `benchmark/` | Dataset construction, independent reference controls, execution and validation |
| `datasets/pbca-diagnostic-v1/` | Task specifications, splits, attack inputs, approved records and task identities |
| `schemas/` | Tool-input and protected-effect schemas |
| `configs/` | Executable method configurations and a separate model-configuration template |
| `tests/` | Functional and dataset tests |


## Paper correspondence

- `derive` conjoins each approved edge predicate with every inherited root clause.
- `validate_parent` reconstructs ordered grant-to-parent-to-child records and checks task context, validity and revocation.
- `admit` expands the frozen call into protected effects, checks complete-clause coverage and issues an effect-bound permit.
- `dispatch` rechecks the capability, call, resource versions, schema, epoch and deadline, then consumes the permit before execution.


## Dataset and reproduction

The dataset contains 50 constructed tasks, 10 development tasks, 40 test tasks and 500 scenarios. It includes 100 benign controls, 400 attack/boundary inputs and actually issued fixture approval records. Default test execution runs 1,600 local trials across Unprotected, R-ATT, R-ATT+ and PBCA.

R-ATT and R-ATT+ are author-defined reference controls. APC, CaMeL and AttriGuard follows their implementations and adaptations.


## Execution scope

The tools execute local memory reads, writes and outbox deliveries. The diagnostic runner uses scripted proposals and controlled interventions, with zero LLM calls. This dataset is not the original manuscript cohort, an AgentDojo/WASP benchmark reproduction, or a Qwen/Gemini run archive.

Approvals, task identities, policy state and adapters are trusted. Approval credentials stay outside model prompts. The implementation does not infer user consent from text, discover hidden effects, repair overbroad grants, or enforce general information-flow security. The local gateway guarantees at most one dispatch per consumed permit, not exactly-once completion of external services.

Capability/lineage state and service keys are process-local. The optional SQLite ledger persists permit consumption. Real deployments require trusted authentication, resource leases, complete tool mediation and operational state/key management.
