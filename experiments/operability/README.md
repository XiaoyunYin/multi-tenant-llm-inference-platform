# Deploy, roll back and observe the gateway

## Hosted deploy-and-rollback rehearsal

One manual GitHub Actions run built Git SHA-tagged gateway images and used
Helm to install the baseline, upgrade to the candidate and roll back on an
ephemeral CPU kind cluster. The setup used a mock engine, Redis and TLS.
The rollback restored the baseline gateway's exact running image digest.
All 14 stages passed, including two authenticated streams through
`data: [DONE]`, a client cancellation and teardown.

The same run verified a live Prometheus scrape with promtool and matched
an OpenTelemetry trace to a completed smoke request. Both the gateway
first-content and request-duration histograms recorded two completed
requests and one client cancellation. Grafana provisions panels for
those histograms.

[Deployment workflow](../../.github/workflows/kind-deploy.yml) |
[Hosted run](https://github.com/XiaoyunYin/multi-tenant-llm-inference-platform/actions/runs/46260374500) |
[Rollback, scrape and trace receipt](hosted-kind-proof.json)

## Burn-rate alert replay

The Prometheus fast and slow burn-rate rules were exercised with
synthetic counter series derived from recorded request rows. The
source windows came from a single AWS EKS session using Qwen2.5-7B-Instruct
BF16 on vLLM 0.29.0 with one or two fixed NVIDIA L4 replicas. Both source
windows offered 2,700 requests at 3 req/s over 900 s. The replay
spliced 8 minutes of the fixed-two control, 15 minutes of the fixed-one
incident and 15 minutes of the fixed-two control to represent recovery.

Both alerts fired 30 s after the synthetic incident began. The fast
alert resolved 45 s after synthetic recovery began, and the slow alert
resolved after 165 s. Both stayed silent in the healthy control and in
the 10% client-cancellation control. Pinned promtool 3.13.0 passed 918
assertions for the rules and replay.

[Prometheus rules](../../deploy/observability/gateway-slo-burn.yml) |
[Recorded GPU test conditions](../autoscaling/README.md) |
[Replay assertion and timeline receipt](burn-rate-replay.json)
