# Routing pilot on two L4s

![Paired throughput and order](r1-throughput.png)

Conditions: 2× g6.xlarge / one L4 each, Qwen2.5-7B-Instruct, vLLM v0.29.0, fixed open-loop 10.92 offers/s and 6,553 offers/run. One synthetic tenant/salt domain; 384 independent 1,024-token prefixes, 96 hot receive 80% of potential references, maximum one output token. Each policy warmed for 600 s then measured for 600 s; all reached the maximum warm-up without meeting the stability criterion, and their measurements remained valid for the descriptive comparison.

Request-result scope: admitted requests only. Throughput is validated cohort completions / fixed 600 seconds, including drain completions. HTTP 429 counts use offered denominators. Each run missed one offer; no admitted failures/censoring. The first block ran prefix hash, least-loaded and round-robin in that order. The second block reversed the order. Prefix hash completed 428 and 298 more requests than round-robin in the paired blocks, exactly matching the reduction in HTTP 429s. Prefix-hash throughput was 7.0709% above round-robin in the first block and 4.8479% above it in the second. Only the first block, where prefix hash ran first, exceeded the 5% descriptive tolerance. The line is not a significance threshold. Throughput and order coincide in these two blocks; neither an order effect nor a causal policy effect is established. No confirmatory interval or general routing-superiority claim.

Aggregate native token-hit fractions for prefix hash across replicas were 0.540/0.551 in the first block and 0.532/0.549 in the second. For least-loaded, samples with any request waiting across the two replicas were 508/1200 and 463/1200, respectively. These give descriptive aggregate counter/sampled-window context, not per-request hit probability, cache usage or eviction evidence.

[chart-data.json](chart-data.json) is a deterministic projection of the reviewed private analysis receipt, bound to its original full commit/path/SHA-256; it contains all six run counts, throughput denominators, paired comparisons and order. Original hardware measurement is not rerun by chart reproduction.

```powershell
uv run --locked --script scripts/render_r1_packet.py --output-dir .cache/r1-chart
```

Run from the repository root. In the private source the renderer reads the hash-pinned committed analysis; in the public snapshot it verifies this exact projection hash. Matplotlib is pinned in the adjacent script lock. [SHA256SUMS](SHA256SUMS) binds this README, chart and projection. No TTFT figure is part of this packet. The result establishes no stable production capacity, tenant isolation, SLO/goodput, cost efficiency, EKS performance, emulator accuracy, exact realized pressure or complete instrumentation.
