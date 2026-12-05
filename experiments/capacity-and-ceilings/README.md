# Single-L4 capacity and tenant ceilings

One session used one NVIDIA L4 (g6.xlarge, On-Demand) in one us-east-1 zone, Qwen2.5-7B-Instruct BF16, stock vLLM 0.29.0, and a Go gateway with Redis admission. The capacity sweep used 1,024-token prompts, a 128-token output cap, 120 seconds of open-loop offers and 60 seconds of drain. The SLO required first content within 1 second and validated completion within 15 seconds of client dispatch. A cell passed when at least 95% of all scheduled offers met the SLO.

The gateway's global admission bound equaled the engine's sequence slots, with no configured waiting allowance.

## Stage A · Capacity sweep

| max-num-seqs | 1 req/s anchor | Highest passing tested rate (req/s) | Lowest failing tested rate (req/s) |
| ---: | --- | ---: | ---: |
| 16 | 120/120 | 1.25 | 1.375 |
| 24 | 120/120 | 1.375 | 1.5 |

The sweep tested 1.25, 1.375, 1.5, 1.75 and 2 req/s. A sweep rate passed with at least two valid repeats and every valid repeat passing. Any valid repeat below the line made that rate fail. The boundary follows the consecutive passing rates from the low end of the ladder. Anchors were classified separately.

At cap 24 and 1.5 req/s, the two sweep repeats met the SLO on 170/180 and 162/180 offers. The bracket repeat reached 180/180. The rate failed under the repeat rule. At the saturated cap-16 rates of 1.5, 1.75 and 2 req/s, the SLO counts were identical across starts (153, 155 and 159, respectively). Those counts reflect the gateway admission rule on the seeded offer tape and do not measure variation across engine starts.

## Stage B · Tenant ceilings

The victim offered 60 requests per repeat. In the primary short pair the neighbor sent 840 requests at 6 req/s over 140 seconds. Goodput uses a 200-second span that includes drain.

| Short-prompt neighbor ceiling | Victim SLO-met offers (out of 60, by repeat) | Mean neighbor SLO goodput (/s) | Mean aggregate SLO goodput (/s) |
| ---: | --- | ---: | ---: |
| 8 | 49, 48 | 0.160 | 0.402 |
| 4 | 57, 56 | 0.215 | 0.497 |

The 95% victim line held in one of the two repeats at ceiling 4.

In the descriptive long pair, the flood prompts were 6,144 tokens. With neighbor ceiling 8, the victim completed 34 of 60 in each repeat and zero met the SLO. At ceiling 1, 52 and 53 of 60 victim offers met the SLO. The neighbor completed 13 requests per repeat at that ceiling and zero met the SLO. KV pressure was a registered risk for the long flood. The observed outcomes do not establish its cause.

Both victim-alone controls met the SLO on 60/60 offers. The summary reports p95 TTFT in seconds to millisecond precision. Client, gateway and Redis agreed on durable grants and token-budget denials in every metered arm.

## Scope and reproduction

The measurements cover one session, one GPU, one zone and synthetic seeded offers, with two repeats per Stage B ceiling. The capacity sweep covers only caps 16 and 24 and 1,024-token prompts.

Run the [public analyzer](../../scripts/analyze_capacity_and_ceilings.py) with Python 3 from the repository root to recount the boundaries and per-arm attainment and goodput from [summary.json](summary.json).
