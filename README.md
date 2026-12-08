# Multi-Tenant LLM Inference Gateway on AWS EKS

A multi-tenant LLM inference gateway in Go. Redis Lua admission enforces per-tenant rate, concurrency and token limits across gateway replicas, and the gateway streams responses from vLLM on NVIDIA L4 GPUs over Server-Sent Events. It runs on AWS EKS with Terraform, Helm, KEDA and Karpenter.

Try it: [CPU quickstart](#quickstart), no GPU needed · Verify: [experiment index](experiments/README.md)

## Headline results

The latency SLO requires first nonempty content within 1 s (reported as time to first token, TTFT) and validated completion within 15 s, both from client dispatch. A request met the SLO when both held. Ordinary requests are those not assigned to the cancellation cohort.

| Result | Conditions | Evidence |
| --- | --- | --- |
| **All 1,620 ordinary requests met both latency targets at 3 offered req/s on two L4s.** The run delivered 92.9 output tokens/s/GPU at an estimated $2.41 per million SLO-qualified output tokens on the GPU-node-time basis. | One EKS run, Qwen2.5-7B-Instruct, 600 s plus drain, 10% assigned cancels | [Capacity and cost](experiments/capacity-cost/README.md) |
| **At 8 offered req/s, the gateway rejected 41% of requests in a median 5.9 ms.** 863 of 4,320 ordinary requests met both latency targets, at an estimated $4.95 per million SLO-qualified output tokens on the GPU-node-time basis. | Same two-L4 EKS run, the separate 8 req/s window (600 s plus drain). Both vLLM replicas reached their 16-sequence ceiling. | [Capacity and cost](experiments/capacity-cost/README.md) |
| **On one L4 at client concurrency 4, median time per output token was 77.1 ms for BF16, 50.7 ms for FP8 and 39.5 ms for AWQ.** | One Qwen2.5-7B-Instruct run, vLLM, client concurrency 4, sequence cap 64, 24 completions per configuration. With warm-up carryover, peak engine running counts were 4, 29 and 32, respectively. | [Single-L4 results](experiments/single-l4/README.md) |
| **The gateway added 2.5–3.0 ms to median stream completion at 1,600 offered req/s on a CPU testbed.** | Three paired direct/gateway blocks with two native gateways, Redis and a fake backend on one Windows CPU testbed | [CPU profiling](experiments/inf036/README.md) |
| **KEDA scaling vLLM from one to two replicas met the SLO on 78.86% of requests, against 2.67% on one fixed replica and 100% on two.** | One EKS session, two fixed L4 nodes, three cycles per configuration, 8,280 scheduled requests each. The second replica first completed a request 194–210 s after burst onset. | [Autoscaling](experiments/autoscaling/README.md) |
| **Lowering a noisy neighbor's concurrency ceiling from 8 to 4 raised the other tenant's SLO-met requests from 49/60 and 48/60 to 57/60 and 56/60.** | One single-L4 session, two repeats per ceiling, 1,024-token prompts, global bound equal to the engine's 16 slots. | [Capacity and tenant ceilings](experiments/capacity-and-ceilings/README.md) |
| **KEDA with Karpenter met the SLO on 14.31% of requests versus 2.68% on one fixed L4.** The demand node was Ready about 39 s after Pending. The new replica first completed a request about 771 s after Pending. | One EKS run, Qwen2.5-7B-Instruct on pinned vLLM, one fixed L4 plus up to one demand L4, 2,760 scheduled requests per arm. Node and request timings use different clocks. | [Cold-node autoscaling](experiments/cold-node-autoscaling/README.md) |

In one single-L4 run, the highest tested rates that met the 95% SLO line were 1.25 req/s at 16 sequence slots and 1.375 req/s at 24. [Capacity and tenant ceilings](experiments/capacity-and-ceilings/README.md)

## Architecture

```mermaid
flowchart LR
    Client --> TLS[NGINX TLS proxy, in-cluster]
    TLS --> G1[Go gateway 1]
    TLS --> G2[Go gateway 2]
    G1 --> Redis[Shared Redis admission]
    G2 --> Redis
    ES[EndpointSlice readiness] -. ready backend identities .-> G1
    ES -. ready backend identities .-> G2
    ES -. discovers .-> V
    G1 --> V
    G2 --> V
    V[vLLM StatefulSet with ready L4 pods]
    V -. scrape .-> P[Prometheus]
    G1 -. scrape .-> P
    G2 -. scrape .-> P
    subgraph Later[Packaging and observability]
        Helm[Helm serving chart]
        D[DCGM exporter]
        Grafana[Grafana dashboards]
    end
    Helm -. packages .-> V
    D -. scrape .-> P
    P --> Grafana
    P -. waiting metric .-> KEDA[KEDA replica autoscaling]
    KEDA -. replica target .-> V
```

The tenant cache salt is derived when tenant policy loads. The gateway
authenticates the tenant and checks input and output limits. Redis atomically
grants rate and concurrency capacity across gateway replicas. EndpointSlice
readiness identifies eligible vLLM replicas and their generations. The gateway
selects one upstream and validates its first SSE item before committing the response.
It attempts reservation release on completion, cancellation or failure, with lease
expiry as the fallback.

## What's built

| Component | What it does | Where |
| --- | --- | --- |
| Shared admission | Redis Lua enforces rate, concurrency, global and healthy-replica bounds. Leases recover lost reservations. Store failure closes admission. | [Admission](internal/admission) |
| Streaming | One upstream attempt, validation before response commit, cancellation propagation and bounded drain. | [Gateway](internal/gateway/handler.go) |
| Routing | Round robin, least loaded and rendezvous prefix affinity with load escape. | [Gateway routing](internal/gateway) |
| Tenant cache salts | HMAC-derived salts separate reuse keys by tenant. | [Routing key](internal/gateway/routing_key.go) |
| Tenant API keys | Tenant-scoped hashed keys and revocation, with model and quota policy. | [Tenant configuration](internal/gateway/tenant.go) |
| Tenant token budgets | Optional Redis fixed-window budgets reserve prompt and output capacity at admission and settle against durable usage. | [Token budget](internal/admission/token_budget.go) |
| Usage metering | Optional Redis token ledger with durable admission, recovery, corrections and reconciliation. | [Metering](internal/admission/metering.go) |
| Infrastructure | Terraform for EC2 GPU pilots and the two-L4 EKS deployment. | [Terraform](infra/terraform) |
| Serving package | Helm chart with optional KEDA replica ownership and DCGM. | [Chart](deploy/helm/inference-platform) |
| Observability | Prometheus first-content and request-duration histograms, OpenTelemetry traces, Grafana, DCGM GPU metrics and multi-window burn-rate alerts. | [Scrape, trace and replay evidence](experiments/operability/README.md) |
| CI/CD | Go and Python checks and frozen evidence validation. A manual Actions workflow installs, upgrades and rolls back SHA-tagged images on CPU kind, verifying the restored baseline digest. | [Checks](.github/workflows/ci.yml) and [hosted rollback evidence](experiments/operability/README.md#hosted-deploy-and-rollback-rehearsal) |

## Results

### EKS streaming and unit cost

One ordered EKS run with Qwen2.5-7B-Instruct on vLLM and two fixed L4s
tested 0.25, 1, 3 and 8 offered requests/s. The 3 req/s point is the
highest tested rate with full ordinary-request attainment. The two
GPU-node estimates use the same node time in each window. The
SLO-qualified column counts output tokens only from validated ordinary
streams that met both latency targets.

| Offered req/s | SLO completions/s | HTTP 429/s | Output tokens/s/GPU | Estimated GPU-node $/1M | Estimated full-session $/1M | SLO-qualified GPU-node $/1M |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.25 | 0.225 | 0.000 | 7.832 | 28.54 | 487.29 | 28.54 |
| 1 | 0.891 | 0.000 | 30.862 | 7.24 | 123.67 | 7.24 |
| 3 | 2.673 | 0.000 | 92.924 | 2.41 | 41.07 | 2.41 |
| 8 | 1.414 | 3.244 | 141.478 | 1.58 | 26.98 | 4.95 |

All 526 sent cancels matched a vLLM frontend abort record.
[Workload and frozen rows](experiments/streaming-eks/README.md) |
[Capacity table and cost basis](experiments/capacity-cost/README.md)

![Latency-SLO goodput and HTTP 429s by offered rate](experiments/capacity-cost/offered-rate.svg)

### Single-L4 tuning and quantization

The BF16 sweep used sequence caps 16, 32 and 64. At 6 offered req/s, the
client dispatched 2.27, 2.67 and 2.95 req/s, respectively. The matched trace
used client concurrency 4. With warm-up carryover, peak engine running
counts were 4 for BF16, 29 for online FP8 and 32 for official AWQ.
The greedy GSM8K check uses strict format-and-answer scoring. Invalid-format
shares were 77%, 71% and 30% of 1,319 items for BF16, FP8 and AWQ, respectively.
![Recorded GPU framebuffer use on one L4](experiments/single-l4/single-l4-grafana.png)

![Weight size, KV capacity and median time per output token](experiments/single-l4/quantization.svg)

[Configurations, timings and quality rows](experiments/single-l4/README.md)

### vLLM and SGLang on one L4

In one direct BF16 run with Qwen2.5-7B-Instruct on one L4, vLLM 0.29.0
and SGLang v0.5.6.post2 met both latency targets on all 150 requests per start
at 1.25 req/s. Median first-token times were 0.402 s for the first
vLLM start, 0.377 s for SGLang and 0.413 s for the vLLM repeat. Each start
used the same 1,024-token prompts, 128-token output cap, 16-sequence cap
and shared KV target. [Engine comparison and saturation caveat](experiments/engine-comparison/README.md#serving-engine-comparison)

### Per-tenant token budgets

In the repeated vLLM BF16 start in that same one-L4 run, tenant A offered
6,144-token prompts and tenant B offered 1,024-token prompts. With request
limits alone, B completed 33/60 requests and met the SLO on 0/60. Adding a
token budget raised those counts to 43/60 and 2/60, while A's durable
completions fell from 71 to 60. B's admitted-request p95 time to first token
went from 15.993 s (n = 33) to 11.493 s (n = 43).
[Matched arms and controls](experiments/engine-comparison/README.md#per-tenant-token-budgets)

### Noisy-neighbor quota

In the single-L4 tuning run (BF16, 16-sequence cap, 20-slot global bound), B completed 62/120 requests with A's quota active (8/120 met the SLO) and 8/120 with that quota lifted under the matched flood. In a separate comparison,
tenant B’s p95 time to first token over completed streams was 7.45 s under
the flood with the quota active (n = 62) and 0.44 s with no neighbor (n = 96).
In the tenant-A-at-quota arm, B completed 60/120 requests and 6/120 met the SLO.
[Arms and terminal counts](experiments/single-l4/README.md#victim-tenant-under-contention)

### Deployment and pod replacement

One separate EKS run on two fixed L4s replaced one of the two gateway pods and one of the two vLLM pods under a one-output-token load. The gateway replacement window completed 5,890 of 5,890 requests. The vLLM replacement window completed 7,892 of 7,894; the other two returned HTTP 502 before any content. The rollout monitor first observed the old vLLM endpoint excluded 0.530 s after deletion; the gateways' own exclusion times were not recorded.
[Deployment and rollout](experiments/streaming-eks/deployment.md)

### CPU overhead and pprof

The two-gateway CPU testbed paired gateway and direct mock streams through a pinned Redis setup.
pprof snapshots were captured separately from the unprofiled latency comparisons.
Only the reported paired load point supports the headline overhead.
[Protocol, overhead and profiles](experiments/inf036/README.md)

<a id="routing-pilot"></a>

### Routing

A pre-registered rerun compared round robin with rendezvous prefix affinity on two L4 GPUs (vLLM, Qwen2.5-7B-Instruct, 5 req/s, six A/B pairs with balanced order). Affinity had fewer 429 rejections and more completions in all six pairs (79–113 vs 115–173 rejections of 2,400 requests) and higher p95 TTFT in all six (+110 to +314 ms). The registered metric was SLO attainment, the share of scheduled requests that met the SLO (the registration calls it goodput). It differed by −3.25 to +1.25 percentage points (mean −0.99, 90% interval −2.42 to +0.44), so the registered result is inconclusive. An earlier two-block pilot at a higher load, with order confounded, also showed more completions for affinity; it measured throughput only and stays below as a descriptive pilot.

[Paired rerun conditions and results](experiments/routing-rerun/README.md)

![Paired throughput in two routing pilot blocks](experiments/r1/r1-throughput.png)

[Pilot conditions and chart](experiments/r1/README.md)

### KEDA autoscaling

KEDA scaled vLLM 0.29.0 with Qwen2.5-7B-Instruct from one to two replicas
on two fixed L4 nodes. In one session with three cycles per arm, 2.67% of 8,280 scheduled requests met
the SLO with fixed-1, 78.86% with KEDA and 100% with fixed-2. The 1-minute
baseline is included. The second replica first completed a request 194–210 s
after burst onset. GPU node count stayed fixed.

![Recorded GPU utilization during KEDA cycle 1](experiments/autoscaling/autoscaling-grafana.png)

[Autoscaling results and conditions](experiments/autoscaling/README.md)

### Latency metrics and alert replay

One hosted CPU kind rehearsal recorded a promtool-clean live scrape
and a matching OpenTelemetry trace, including the gateway's first-content
and request-duration histograms. In a synthetic replay derived from
recorded Qwen2.5-7B-Instruct requests in the one- and two-L4 KEDA session,
both burn-rate rules fired 30 s after incident onset. They stayed silent
in the healthy and client-cancellation controls.
[Hosted verification and replay conditions](experiments/operability/README.md)

### Redis restart under live streams

In a CPU fault study with two gateways and mock SSE backends, an empty Redis restart let live backend streams reach 80 against a shared limit of 40 for about 3.1 s in all three trials. With the append-only file retained, the peak stayed at 40. [Redis restart trials and conditions](experiments/redis-restart/README.md)

## How results are checked

The benchmark sessions were pre-registered: the workload, the request population and the pass rules were written down before data collection. The EKS deployment run and the first routing pilot are descriptive. Frozen rows and checksums support independent recounts.
Cloud runs end with verified teardown and a separate inventory.

## Limitations

- The Karpenter NodePool, EC2NodeClass and their Terraform are not in this snapshot; the [cold-node page](experiments/cold-node-autoscaling/README.md) has the measured result.
- The streaming and tuning results each cover one run with their exact model, runtime and load conditions.
- The engine comparison describes two runtime pins on one L4. The cold-node result describes one EKS replay, with no cross-zone capacity inference.
- The routing rerun covers one session, one model, one measured rate and one availability zone.
- The single-L4 capacity and tenant-ceiling run covers one session and one zone. Capacity used only caps 16 and 24 and seeded synthetic 1,024-token prompts.
- GPU nodes stayed fixed and billed in the KEDA-only test. The Karpenter replay measured cold scale-out. Its scale-in observer reached its deadline.
- Cache isolation was shown by a direct probe. Both routing experiments use a single tenant.
- Cancellation joins measure vLLM frontend abort submission. Per-request scheduler and KV release remain unmeasured.
- CPU overhead includes Redis and the tested gateway path on the local fake-backend workload.

## Quickstart

From the repository root on a clean checkout, install Go 1.26, Python 3.12 through uv,
a running Linux-container Docker engine, and curl 7.76 or later. The pinned tokenizer fetch uses the network.
The demo then runs Redis, the CPU fake backend and a native Go gateway on loopback.
It sends one authenticated streaming curl and cleans up its processes and Redis container.

```sh
uv run --project python --locked python -m inference_platform.stage_c_tokenizer --fetch --fetch-only
uv run --project python --locked python scripts/cpu_quickstart.py
```

The stream ends with:

```text
data: [DONE]
```

[Demo runner](scripts/cpu_quickstart.py) | [Manual local setup](deploy/local/README.md)

## Repository map

| Directory | Contents |
| --- | --- |
| [cmd](cmd) | Go service entry points |
| [internal](internal) | Gateway, admission and runtime implementation |
| [python](python) | Fake backends, workload clients and analysis |
| [deploy](deploy) | Local, Kubernetes, Helm and observability configuration |
| [infra](infra) | Terraform and provider wiring |
| [security](security) | Secret-scanning configuration |
| [Experiment index](experiments/README.md) | Reviewed results and frozen rows |
| [scripts](scripts) | Demos, validation and operators |
| [.github](.github) | CI workflow |

## Related systems

llm-d documents Kubernetes-native serving and routing. SGLang documents a model-serving runtime.
This project measures its gateway and reports a descriptive single-L4 comparison of pinned vLLM and SGLang configurations.
[Version-pinned references](experiments/related-systems.md)

## License

[MIT](LICENSE)
