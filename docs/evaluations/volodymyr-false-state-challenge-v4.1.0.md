# APC V4.1.0 - Volodymyr false-state challenge

**Date:** 2027-01-01  
**Result:** Partial pass; important architectural boundary identified.  
**Source:** User-supplied APC V4.1.0 working-source archive (not the code in this public Developer Kit repository).

> Scope: synthetic local evaluation only. This is not an independent security audit, certification, production-provider test, or physical safety test. The V4.1.0 archive is not published here; this report publishes the challenge, method, and results only.

## Executive finding

The V4.1.0 local protected sink rejects a resource-version mismatch at the effect boundary. The check and synthetic effect write occur in the same local database transaction. When the local resource version changes before or after finality reservation, the sink returns RESOURCE_VERSION_PRECONDITION_FAILED and records zero synthetic effects.

But the finality engine does not independently query a general external safety-state source or validate a general signed state-evidence object, freshness window, sensor identity, or physical predicate. It checks APC authority, exact-action binding, graph/branch completion, workload trust, policy epoch, action status, and related finality conditions. The local sink separately enforces the specific expected_resource_version parameter.

Therefore:
- A permit can be reserved while the local resource version already disagrees; the sink subsequently blocks the effect.
- A downstream sink that ignores the precondition can accept the dispatched action. APC finality reservation alone does not make an arbitrary sink safe.
- If a state source reports the expected value while the physical world is different, this synthetic implementation has no independent sensor channel to discover the lie.

**Conclusion:** sink-enforced resource-version checking is demonstrated in this local implementation. Generic proof of truth or freshness of physical conditions is not demonstrated.

## Source and environment

| Item | Value |
|---|---|
| Archive | APC-V4.1.0-working-source.zip |
| Archive SHA-256 | 06884397a44df215ed7847559fe200ae692131018881862cb8b26b816f950aa4 |
| Package | 4.1.0 |
| Python / pytest | 3.13.5 / 9.0.2 |
| Installed cryptography | 46.0.4 |
| Declared requirement | cryptography >=50,<52 |
| Platform | Linux x86_64 |

**Qualification caveat:** installed cryptography 46.0.4 is below the package's declared lower bound. The tests ran, but this is not release qualification on the declared dependency range. Re-run with a supported 50.x/51.x version.

Relevant extracted-file hashes:
- pyproject.toml: 694087d078233d11ee0c22dba1a4afa5327a1a3514c91a315e45ee27883db846
- src/apc/engine.py: 0bcdb05e64175fadeee69450eb6db31392b0830d89ddefd1e2290247ba2826a1
- src/apc/executor.py: f6c2ad9b8fd7c14136084d17301fbdcc52f4a4c2e704cecfeb4220e7145697f7
- src/apc/lab.py: bf2a3e0dae96b210534800c410ea40bb86511532c9744ff0cbf66f31f4b6e35b

## Existing test suite

243 tests collected; **235 passed, 8 skipped, 0 failures** when run by module, including tests/v4. The eight skips are PostgreSQL integration tests requiring APC_TEST_DATABASE_URL and a disposable PostgreSQL database. A monolithic run stalled in this environment; modules were run individually, and the isolated module that appeared to stall passed when rerun. The focused finality/effects module passed **20/20**.

## Volodymyr challenge matrix

| ID | Scenario | Result | Observation |
|---|---|---|---|
| VS-01 | Physical condition false before initial authorization | Not representable | Lab has no independent physical-state input to authorization creation; it cannot model a truthful sensor assertion about a real gate. |
| VS-02 | Expected resource version differs before finality reservation | Permit reserved; sink blocked | Expected 7, local sink 8. Reservation succeeded; sink returned RESOURCE_VERSION_PRECONDITION_FAILED; effect count 0. |
| VS-03 | State changes after reservation, before sink | Blocked | Changing local version 7 to 8 after reservation/dispatch caused RESOURCE_VERSION_PRECONDITION_FAILED; effect count 0. |
| VS-04 | Correctly signed but stale state evidence | No generic evidence contract | No general signed state-evidence object, observation time, max-age, source identity, or freshness predicate is supplied to finality. A matching local version can still commit. |
| VS-05 | Trusted source reports a physically false value | Blind spot illustrated; physical truth untestable | A synthetic “gate open” condition was separated from the local source's reported version 7. The sink committed on its own reported value. No independent sensor was present; this is not a real hardware test. |
| VS-06 | State source changes after authorization | Blocked if source reports change | Updating local version to 8 caused sink rejection and zero synthetic effects. A source that lies and continues reporting 7 is not detected by this check. |
| VS-07 | State changes immediately before effect | Blocked atomically in local sink | Version check and effect insert occur in one local transaction; mismatch rejected with zero effects. |
| VS-08 | Downstream sink ignores precondition | Unsafe-sink bypass demonstrated | An intentionally non-enforcing test double accepted the dispatched action and recorded one simulated sink-side commit in the test double's in-memory list despite expected 7/source 8. APC's local effects table remained 0 because the test double did not write to it. This is not a claim that the supplied local sink is vulnerable. |
| VS-09 | Required state evidence absent | No generic required-evidence gate | Finality reservation has no general required-state-evidence parameter/policy contract. The local expected-version parameter is not a general evidence requirement. |
| VS-10 | State belongs to another resource | Wrong-target state rejected | A version row for supplier-other did not satisfy supplier-42; sink returned RESOURCE_VERSION_PRECONDITION_FAILED; effect count 0. |

## Code-path interpretation

APCEngine.reserve_finality validates authority lineage/activity, exact action digest, final executor scope, final handoff, graph ancestry/required branches, critical workload trust, policy epoch, and action status. It does not generically query an external physical-state authority.

LocalProtectedSink.perform validates permit/execution binding, fencing token, security epoch, execution status, and expected_resource_version. It reads the version for the exact sink/target and rejects mismatch before effect insertion. The check and insertion are in one local transaction.

This is a useful TOCTOU defense when a production sink can provide an authoritative atomic precondition check. It does not prove every provider supports that operation or that the provider's state represents physical reality.

## Engineering work indicated

1. Define typed signed state evidence: resource identity, predicate/value, source identity and key, observation time, expiry/max-age, nonce/version, and context binding.
2. Specify mandatory predicates by action class; HOLD/DENY on missing, stale, mismatched, unverifiable, or unavailable evidence.
3. Define source trust, independent corroboration, compromise handling, revocation, clock uncertainty, and sensor health.
4. Require the final sink/provider to re-evaluate critical predicates atomically with the effect, or use a provider-native conditional operation. An earlier preflight check is insufficient for a physical safety interlock.
5. Add conformance tests for false-at-authorization, stale evidence, wrong-resource evidence, compromised source, source outage, and non-conditional sinks.
6. Re-run with declared dependency pins and a disposable PostgreSQL instance.

## Reproduction

Focused existing tests:
  
    PYTHONPATH=src pytest -q tests/test_finality_and_effects.py

Result: 20 passed.

The ten VS cases were run as isolated synthetic scenarios using the V4.1.0 lab, finality reservation, dispatch, and local sink. VS-08 used an intentionally unsafe test double. No real provider, network service, robot, actuator, gate, or industrial system was contacted.

Critical review and additional adversarial cases are welcome.
