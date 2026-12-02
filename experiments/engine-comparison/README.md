# vLLM, SGLang and tenant token budgets on one L4

One On-Demand EC2 g6.xlarge with an NVIDIA L4 ran Qwen2.5-7B-Instruct in BF16
with vLLM 0.29.0 and SGLang v0.5.6.post2. The latency SLO requires first
content within 1 s and validated completion within 15 s of dispatch.

## Serving engine comparison

A direct loopback client used greedy decoding, 1,024-token prompts, a
128-token output cap, a 16-sequence cap and a shared 57,344-token KV target.
Each load point offered requests for 120 s and allowed 60 s for drain.
The run started vLLM, then SGLang, then repeated the vLLM start. Each start
used the same offer schedule at each of the four rates.

| At 1.25 offers/s | SLO met | Median time to first token | Median time per output token |
| --- | ---: | ---: | ---: |
| vLLM initial start | 150/150 | 0.402 s | 86 ms |
| SGLang | 150/150 | 0.377 s | 96 ms |
| vLLM repeat start | 150/150 | 0.413 s | 90 ms |

All three starts also met the SLO on every offer at 0.5 and 1 offer/s.
At 3 offers/s the saturated harness produced the same outcome counts in
all three starts (224 completed, 16 partial, 32 failed, 88 missed offers).
Only latencies describe engine differences at that saturated load point.
A separate SGLang gateway smoke validated three of three streams and
confirmed health after drain.

[Per-start results for all four loads](engine-results.csv)

## Per-tenant token budgets

The repeated vLLM BF16 start used the same 16-sequence cap. Tenant A
offered 6 requests/s with a 20 s lead and tenant B offered one request
every 3 s for 180 s, followed by a 45 s drain. B used 1,024-token prompts
in all arms, and A used either 6,144-token prompts or 1,024-token controls.
The output cap was 128 tokens. The concurrency bounds were 10 for A and 6 for B.

| Long-prompt neighbor | B completed | B p95 time to first token | B met SLO | A durable completions |
| --- | ---: | ---: | ---: | ---: |
| Request limits | 33/60 | 15.993 s (n = 33) | 0/60 | 71 |
| Request limits and a token budget | 43/60 | 11.493 s (n = 43) | 2/60 | 60 |

The token arm recorded budget denials in both full windows. With short
prompts from A, B completed 60/60 in both arms. The first-token p95 uses
the admitted population, with requests that produced no content counted
as censored. Both long-prompt arms had zero censored requests.

[All four token-budget arms](token-budget-results.csv)
