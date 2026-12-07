# EKS deployment and pod replacement

One separate EKS run on two fixed L4s replaced one of the two gateway pods and one of the two vLLM pods under a one-output-token load. The gateway replacement window completed 5,890 of 5,890 requests. The vLLM replacement window completed 7,892 of 7,894; the other two returned HTTP 502 before any content. The rollout monitor first observed the old vLLM endpoint excluded 0.530 s after deletion; the gateways' own exclusion times were not recorded.

The run used Qwen2.5-7B-Instruct, vLLM 0.29.0, shared Redis and an
in-cluster TLS client in us-east-1c. The rollout monitor observed the
replacement vLLM pod Ready 180.408 s after deletion. These are one-session
observations for this short-output workload.

[Frozen rollout readback](rollouts.json)
