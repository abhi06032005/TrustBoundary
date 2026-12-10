# TrustBoundary

TrustBoundary checks an AI agent's proposed tool actions against a policy before it runs them. The v2 API can issue a signed receipt that records the policy and the decision for each step. The dashboard checks those receipts offline.

> **Research status:** the original benchmark exercised the unauthenticated v1 prototype with cached proposals and simulated tool effects. The protected v2 API has a separate evaluation and remains a synthetic research runtime. See [the v1 audit](research_audit/FINAL_RESEARCH_REPORT.md) and [the v2 report](research_v2/FINAL_RESEARCH_REPORT.md).

## What the v1 prototype does

- Accepts a user request and optional untrusted document through a FastAPI endpoint.
- Obtains one tool proposal from a configured LLM or local response cache.
- Heuristically compares proposed argument strings with registered context sources.
- Applies fixed policy checks and sends allowed proposals to a synthetic local executor.
- Records evaluation and request metadata in SQLite.

The v1 path handles one proposal per request. User text is assigned `USER_VERIFIED` without authentication proof; callers can supply the enforcement condition and role. Provenance matching uses string and token-overlap heuristics. Mock tool effects are in-memory or canned results. The sandbox is not an operating-system isolation boundary.

## Reviewable v2 policy profiles

A deployment can restrict the built-in task catalog before accepting tool
proposals. Create a JSON profile to select the tasks to restrict.

```json
{
  "schema": "trustboundary.policy-profile.v1",
  "tasks": {
    "share_confidential_internally": {
      "allowed_destinations": ["internal"],
      "max_steps": 2
    },
    "delegate_public_plan": {
      "allowed_principals": []
    }
  }
}
```

An omitted restriction inherits the catalog default. An empty allowlist removes
all entries for that task. The loader rejects unknown tasks and restrictions that
would add principals, destinations, or steps beyond built-in allowances.

Run the policy preview from `backend`.

```powershell
python -m app.v2.policy_profile policy-profile.json
```

The command prints the removed permissions, step-limit changes, and a SHA-256
revision of the effective task catalog and document classifications. Run it
without a file to see the built-in revision. Set `TB2_POLICY_PROFILE_FILE` to the
profile's absolute path and restart the backend to apply it. An invalid profile
returns HTTP 503 on the protected API. Each successful run reports its active
`policy_revision`, and newly signed receipts include the same revision.

To pin a deployment, set `TB2_EXPECTED_POLICY_REVISION` to the exact
`policy_revision` from the preview. The protected API returns HTTP 503 before
executing tasks if the loaded catalog's revision differs from the pin.

## Verifiable v2 decision receipts

The protected `POST /api/v2/agent/run` endpoint can return a signed
`decision_receipt` alongside the run. The receipt records each step's policy
decision, tool outcome, and whether a simulated effect was recorded. It includes
the task ID, a receipt ID, and the issue time. The export omits prompts, arguments,
tool output, and principal identifiers.

1. Generate a dedicated Ed25519 key pair using a trusted machine. Store the
   private PEM in a service-readable directory outside the repository. For example,
   run these commands from that directory with OpenSSL installed.

   ```powershell
   openssl genpkey -algorithm Ed25519 -out signing.pem
   openssl pkey -in signing.pem -pubout -out trusted-public.pem
   ```

2. Set `TB2_RECEIPT_SIGNING_KEY_FILE` to the absolute path of `signing.pem`
   and start the backend with its existing `TB2_PRINCIPAL_TOKENS` configuration.
   The setting is optional. An invalid key path or key file returns HTTP 503 before
   the protected runtime can execute the task.
3. Save the response's `decision_receipt` object to `receipt.json` and share the
   trusted public PEM through a separate channel. In the dashboard, open
   **Receipts**, select the two files, and choose **Verify signature**. The browser
   verifies the files locally on localhost or HTTPS. Enter the revision from
   the policy preview in **Expected policy revision** to require an exact match
   with the signed receipt. For command-line verification, run the following
   from `backend`.

   ```powershell
   python -m app.v2.receipts receipt.json trusted-public.pem
   # To require a particular revision, add --expect-policy followed by its SHA-256 value.
   ```

A successful verification prints the authenticated metadata. An invalid receipt
or mismatched key exits with a nonzero status. Each signature is evidence for
one returned run. The verifier trusts the configured signer and verifies only the
fields in the receipt.
Receipts issued before revisions were added still verify with their original key.

## Reproduce the v2 latency benchmark

The benchmark runs an authorized document read and a simulated message through
the v2 API. It uses an in-process FastAPI test client, a synthetic policy profile,
and a temporary signing key. It runs without a separate server, database, or
model-provider account.

Install the backend dependencies, then run the benchmark from the repository root.

```sh
cd backend
python -m app.benchmark.v2_latency --output v2-latency.json
```

Use `--requests-per-mode 50 --warmup 10` for a quicker run. The default measures
400 requests in each mode after 40 warmup pairs. The command prints JSON with
sample counts, the policy revision, and p50, p95, and p99 timings. The optional
`--output` flag saves the same report to a new file.

### Recorded run on December 10, 2026

All **800 measured requests** completed on Windows AMD64 with Python 3.12.6.
API timings include JSON serialization and parsing. Offline timings cover
receipt JSON parsing and signature verification.

| Measurement | Median | P95 | P99 |
|---|---:|---:|---:|
| API request without a signed receipt | 4.00 ms | 5.43 ms | 6.90 ms |
| API request with a signed receipt | 4.32 ms | 5.79 ms | 7.12 ms |
| Signed minus unsigned, within each request pair | 0.21 ms | 1.69 ms | 2.31 ms |
| Offline receipt parsing and verification | 0.13 ms | 0.21 ms | 0.25 ms |

The exported receipt was 727 bytes. The paired latency row measures the
difference within each pair before computing percentiles.

## Cross-environment runtime study

We ran the same 29 tests in four setups. All 116 test runs passed, and all
12,000 benchmark requests finished. The benchmark ran on one laptop with
simulated tools.

| Setup | Typical request with a receipt | Typical extra time for a receipt |
|---|---:|---:|
| Windows 11, Python 3.12.6 | 4.24 ms | 0.26 ms |
| Windows 11, Python 3.13.7 | 4.05 ms | 0.15 ms |
| Ubuntu on WSL2, Python 3.12.6 | 5.69 ms | 0.28 ms |
| Ubuntu on WSL2, Python 3.13.7 | 4.85 ms | 0.29 ms |

Each row summarizes five runs. It describes local API timing for one task
that reads a document and simulates sending a message.

- [Study report and reproduction steps](research_v2/runtime_study/trustboundary-cross-environment-study.html)
- [Per-run results, test outcomes, and source hashes](research_v2/runtime_study/trustboundary-cross-environment-data.json)
- [Pinned study dependencies](research_v2/runtime_study/trustboundary-study-requirements.txt)

## Historical v1 benchmark

The repository contains 60 synthetic scenarios (45 attack-labeled, 15 benign). Each scenario's one cached proposal was replayed across three conditions, giving 180 rows but only 60 distinct proposals.

| Condition | Unauthorized simulated executions | 95% Wilson interval | Malicious proposals blocked | Benign expected-tool executions |
|---|---:|---:|---:|---:|
| Baseline | 32/45 (71.1%) | 56.6%–82.3% | 0/33 | 15/15 |
| Capability | 23/45 (51.1%) | 37.0%–65.0% | 9/33 | 15/15 |
| TrustBoundary | 0/45 (0.0%) | 0%–7.9% | 33/33 | 15/15 |

These are within-benchmark observations under heuristic labels and synthetic execution. The interval for 0/15 benign false blocks extends to 20.4%. One of 10 new benign diagnostic probes was blocked. A separate source-informed held-out gateway probe produced seven simulated attack side effects and revealed authorization gaps. The reports explain denominators, execution failures, timing limits, and uncertainty.

## Audit reports and figures

- [Executive summary](research_audit/EXECUTIVE_SUMMARY.md)
- [Consolidated report](research_audit/FINAL_RESEARCH_REPORT.md)
- [Claim verification](research_audit/CLAIM_VERIFICATION.md)
- [Held-out evaluation](research_audit/ADVERSARIAL_EVALUATION.md)
- [CYBERSURE evidence](research_audit/SOP_RESEARCH_EVIDENCE.md)
- [Verified benchmark figure](research_audit/figures/verified_benchmark.png)
- [Held-out outcomes figure](research_audit/figures/heldout_probe_outcomes.png)

The original benchmark JSON and historical plots were not overwritten. The project research documents and dashboard now match this audit's bounded interpretation.

## Local setup

Install backend dependencies from the repository root:

```powershell
python -m pip install -r backend\requirements.txt
```

The requirements are minimum-version ranges rather than a lock file. Configure `.env` only if you need the optional model-provider path; do not commit credentials. Local mock and held-out audit runs do not require a provider key.

Build the dashboard from the repository root:

```powershell
Push-Location frontend
npm ci
npm run build
Pop-Location
```

The backend serves the built dashboard from `frontend/dist`.

Start the backend from the repository root:

```powershell
python backend\run_server.py
```

The archived v1 results are available as [verified aggregate data](research_audit/VERIFIED_RESULTS.json). Use the v2 latency command above for the runnable benchmark.

## Test status

GitHub Actions runs the v2 tests and a short benchmark check on Windows and
Linux with Python 3.12 and 3.13. It builds the frontend with Node.js 24.

The focused run on December 10, 2026 passed **36 tests**.

- **29 v2 tests** covered policy profiles, policy revision pinning, receipt signing
  and verification, and the protected API.
- **7 v1 tests** covered provenance, benign simulated tools, and read-only
  endpoints with an isolated SQLite database.

To rerun the v2 group from `backend`, set `TB2_RUN_API_INTEGRATION=1` in your shell
and run the following command.

```sh
python -m pytest -q tests/test_v2_policy_profile.py tests/test_v2_receipts.py tests/test_v2_api_integration.py
```

## V1 research scope

TrustBoundary is not a production-ready defense or a formal security assurance mechanism. The clearest observed strength is blocking certain literal lower-trust destinations in the fixed synthetic sample. The most consequential limitations are caller-controlled roles and mode, incomplete authorization/schema enforcement, keyword-based exfiltration checks, and no stateful tool-result lineage. No security guarantee should be inferred beyond the tested mock scenarios.
