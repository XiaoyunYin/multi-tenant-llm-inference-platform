# Paired routing rerun on two L4s

Does rendezvous prefix affinity improve SLO attainment over round robin on two L4s without worsening tail time to first token (TTFT) beyond the registered guardrail?

## Conditions

One EC2 session used two g6.xlarge instances with one NVIDIA L4 each, two gateways with shared Redis admission, and vLLM serving Qwen/Qwen2.5-7B-Instruct. The pre-registered round-robin ladder selected 5 requests/s, the first step with SLO attainment at or below 95%. SLO attainment was 100% at 3 and 4 requests/s and 91.83% at 5 requests/s.

A used round robin. B used rendezvous routing keyed on the tenant-salted prefix, with load escape enabled. Each pair replayed the same offer schedule under both policies, after cache and Redis resets before each run. Each run measured 2,400 scheduled offers. Pairs p1, p4 and p5 ran A first. Pairs p2, p3 and p6 ran B first. All six pairs were valid, every offer was dispatched, and no spare was used.

## Registered decision rule

The registration calls SLO attainment “goodput”. It is the share of scheduled offers that produced a validated complete stream with first content within 1 s and completion within 15 s of dispatch. The denominator includes 429s, failures and undispatched offers. Each paired effect is B minus A in percentage points.

A decisive result requires six valid effects with the same sign, each strictly greater than 5 percentage points in absolute value. In every pair, both arms need at least 400 TTFT samples. The arm with higher SLO attainment must have a p95 TTFT at most the larger of 1.10 times the other arm's p95 and the other arm's p95 plus 100 ms. TTFT uses admitted streams with first content, including streams that later failed. Any missed criterion makes the result inconclusive.

## Six paired results

| Pair | Order | HTTP 429 A | HTTP 429 B | p95 TTFT A (ms) | p95 TTFT B (ms) | SLO attainment A | SLO attainment B | Effect B − A (pp) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| p1 | A then B | 115 | 81 | 610 | 923 | 94.750% | 92.875% | −1.875 |
| p2 | B then A | 173 | 93 | 776 | 959 | 91.000% | 91.917% | +0.917 |
| p3 | B then A | 135 | 87 | 752 | 989 | 93.333% | 91.667% | −1.667 |
| p4 | A then B | 120 | 79 | 627 | 906 | 94.458% | 93.125% | −1.333 |
| p5 | A then B | 152 | 113 | 729 | 1,037 | 92.542% | 89.292% | −3.250 |
| p6 | B then A | 143 | 90 | 838 | 948 | 91.000% | 92.250% | +1.250 |

**The registered result is inconclusive.** Affinity had fewer 429s, more completions and higher p95 TTFT in every pair. Effects had mixed signs, none reached 5 pp in absolute value, and the affinity arm with higher SLO attainment failed the TTFT guardrail in p2 and p6.

## Uncertainty

| Statistic | Result |
| --- | ---: |
| Mean paired effect | −0.99 pp |
| Median paired effect | −1.5 pp |
| Paired t 90% interval | −2.42 to +0.44 pp |
| Exact two-sided sign-test p-value | 0.6875 |

The interval and sign test use the six within-session effects and assume independent pairs. The session was not repeated.

## Cache and treatment fidelity

The pooled prefix-cache hit ratio was 31.4% for A and 35.6% for B, using the sum of vLLM hit-token counter deltas divided by the sum of query-token counter deltas across both replicas and all six runs per arm. Among offers assigned to a backend in B, 77–81% went to the predicted affinity backend. B recorded 444–526 load escapes per run.

## Scope

The rerun covers one session, one model, one measured rate and one availability zone. It measures the full routing policy, including tokenization and load escape, under a single synthetic tenant. The [earlier pilot](../r1/README.md) measured throughput at a different load; this rerun adds the latency-qualified measure, which was inconclusive.

The [measurement summary](summary.json) contains per-run counts, timings and cache counters. From the snapshot root, run `python scripts/analyze_inf066.py` to recalculate the paired effects, guardrail outcomes, uncertainty and pooled cache ratios from those aggregates. [Public analyzer](../../scripts/analyze_inf066.py)
