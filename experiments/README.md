# Experiments

| Folder | What it covers |
| --- | --- |
| [Single-L4 calibration](inf011/README.md) | First single-L4 model calibration, including fit, cache telemetry and short streaming bursts. |
| [CPU overhead and pprof](inf036/README.md) | CPU gateway overhead and pprof profiles against direct mock streams. |
| [Local Kubernetes rollouts](inf037a/README.md) | Local Kubernetes gateway and backend rollouts with live mock streams. |
| [Saturation and prefix-cache replay](r0/README.md) | Single-L4 saturation and prefix-cache replay, with a CPU allocator replay. |
| [Two-L4 routing pilot](r1/README.md) | Descriptive two-L4 routing pilot comparing throughput and HTTP 429s across two blocks. |
| [single-l4](single-l4/README.md) | Sequence caps, quantization, answer quality and noisy-neighbor behavior on one L4. |
| [streaming-eks](streaming-eks/README.md) | Two-L4 EKS streaming under load, cancellation and pod replacement. |
| [autoscaling](autoscaling/README.md) | KEDA replica scale-out and SLO attainment on two fixed L4 nodes. |
| [cold-node-autoscaling](cold-node-autoscaling/README.md) | KEDA and Karpenter cold-node scale-out, readiness and SLO attainment. |
| [engine-comparison](engine-comparison/README.md) | vLLM and SGLang serving on one L4, plus a tenant token-budget comparison. |
| [capacity-cost](capacity-cost/README.md) | Throughput, SLO goodput, overload rejection and estimated unit cost by offered rate. |
| [operability](operability/README.md) | Hosted rollback, live metrics and traces, and latency-alert replay. |
| [redis-restart](redis-restart/README.md) | Shared admission after a Redis restart while mock SSE streams stay open. |
| [schema](schema/README.md) | Record formats for workload configs, scheduled requests and outcomes. |
| [examples](examples/README.md) | Synthetic workload configurations, traces and outcomes for smoke tests. |
| [routing-rerun](routing-rerun/README.md) | Pre-registered six-pair comparison of round robin and prefix affinity on two L4s. |
| [capacity-and-ceilings](capacity-and-ceilings/README.md) | Single-L4 capacity pass lines and victim-tenant SLO attainment under neighbor ceilings. |
