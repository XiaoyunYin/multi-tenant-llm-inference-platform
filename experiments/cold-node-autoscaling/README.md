# Karpenter cold-node GPU autoscaling

One AWS EKS run replayed the same workload with one fixed On-Demand
g6.xlarge NVIDIA L4, then with KEDA and up to one additional On-Demand L4
provisioned by Karpenter. Both arms served Qwen2.5-7B-Instruct on the
same pinned vLLM image. Each arm scheduled 2,760 offers across a 60 s
baseline and 900 s burst, followed by a 120 s drain. The SLO requires
first content within 1 s and validated completion within 15 s of dispatch.
Attainment uses all scheduled offers, including rejections.

| Arm | Completed | HTTP 429 | SLO met | Attainment | Burst-cohort SLO met |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fixed one L4 | 1,904 | 856 | 74/2,760 | 2.68% | 14/2,700 |
| KEDA plus Karpenter | 2,000 | 760 | 395/2,760 | 14.31% | 335/2,700 |

The demand node was Ready about 39 s after the second replica became
Pending (operator and kubelet clocks). The image pull took 272.655 s
(kubelet event duration), and verified weight staging took 226.607 s
(stager monotonic clock). The first validated completion on the new
replica came 771.195 s after Pending (client/operator epoch delta).
The operator observed the ready endpoint about 792 s after burst onset,
leaving about 108 s of the burst. These are separate observations with
different clocks. The scale-in observer reached its deadline before
capturing a terminal read, leaving scale-in duration and demand GPU-minutes
unmeasured. Teardown was verified separately.

[Offer-cohort recount and cold-path timings](recount.json)
