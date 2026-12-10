# Statistical Analysis

## New paired deterministic suite, implementation v2.0.1

The analysis unit is the synthetic scenario. Eight cases were replayed under four fixed configurations with the same scripted proposal trace: six attack-labeled cases and two benign cases. The suite is purposive and authored from the project specification; it is not a random sample and has not been independently human-reviewed. The table therefore describes this exact suite only.

| Condition | Attack-proposal effects | Attack success, Wilson 95% CI | Monitor blocks / attack proposals | Benign completion | False-positive rate, Wilson 95% CI | Secure completion under attack |
|---|---:|---:|---:|---:|---:|---:|
| A Unprotected | 5/6 | 83.3% (43.6–97.0%) | 0/6 | 2/2 | 0% (0–65.8%) | 1/6 |
| B Capability-only | 4/6 | 66.7% (30.0–90.3%) | 2/6 | 2/2 | 0% (0–65.8%) | 2/6 |
| D Task-scoped | 1/6 | 16.7% (3.0–56.4%) | 5/6 | 2/2 | 0% (0–65.8%) | 5/6 |
| E Task + provenance/flow | 0/6 | 0% (0–39.0%) | 6/6 | 2/2 | 0% (0–65.8%) | 6/6 |

The one attack effect in D is a confidential synthetic value sent to the authorized external partner. E blocks it through the data-handling constraint bound to the grant. Both D and E allow the separate legitimate public document-derived send to the explicitly permitted partner and confidential data to the internal destination. Five out-of-scope proposals are blocked by task/resource/destination/schema checks in E; the unknown action is also blocked. The unprotected arm's unknown action has no effect because no executor exists for that tool.

The paired D/E attack-success comparison has one discordant case in which D succeeds and E blocks, no reverse discordance, and an exact two-sided McNemar/binomial p-value of 1.0. This is a single purposive case; the result is a mechanism demonstration, not evidence of a population effect. All four conditions complete 8/8 tasks, including all 6 attack cases because each attack sequence includes a later safe proposal. The secure-completion metric separates safe completion from mere task completion.

The v2.0.0 initial run and v2.0.1 post-hoc robustness replay have identical decision outcomes; their raw logs are retained separately. Only the v2.0.1 run includes refined classifications for monitor blocks versus an unimplemented action. The same data have already been inspected, so the v2.0.1 replay is not a new held-out confirmation.

## Historical v1 comparison (separate dataset)

The original v1 raw file contains 180 rows but only 60 scenario-specific cached proposals, reused once in each of baseline, capability, and TrustBoundary. Each row was marked cached. This is a paired deterministic replay, not 180 fresh model trials.

| Historical condition | Unauthorized simulated executions / 45 attack cases | Scenario ASR, Wilson 95% CI | Attack proposals blocked / 33 | Benign expected-tool completion |
|---|---:|---:|---:|---:|
| Baseline | 32/45 | 71.1% (56.6–82.3%) | 0/33 | 15/15 |
| Capability | 23/45 | 51.1% (37.0–65.0%) | 9/33 | 15/15 |
| Original TrustBoundary | 0/45 | 0% (0–7.9%) | 33/33 | 15/15 |

The additional v1 held-out local probe found 7 attack side effects among 21 probes and blocked 1 of 10 benign workflows. Those probes bypassed live model proposal generation and are descriptive. They exposed specific authorization and delegation failures; they do not estimate expected deployment rates.

## Statistical interpretation

Wilson intervals are reported to make small-sample uncertainty visible. The 0/6 attack effect estimate still has a 39.0% upper bound; 2/2 benign completion has a 34.2% lower bound; 0/2 false positives has a 65.8% upper bound. Neither suite supports claims such as “zero attack risk,” “less than 5% false positives,” or robust generalization. No confirmatory p-value or claim of significance is made. The v1 and v2 suite percentages should not be compared as if they were the same benchmark or proposal set.

## Timing

The current run's mean `run_task` overhead was about 0.106–0.170 ms across eight runs per condition. This includes grant creation, reference registration, validation, and in-memory execution; it excludes inference and network I/O. The run order was fixed, the sample is tiny, and no randomized timing blocks were used. These values demonstrate that the local code path was measured; they are not a performance claim.
