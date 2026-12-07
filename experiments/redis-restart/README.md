# Redis restart under live streams

A shared Windows CPU laptop ran two native Go gateways, Redis in a local
container and two barrier-held mock SSE backends. Each trial started with
20 live streams per gateway and a shared concurrency limit of 40. A
recovery offer was scheduled every 50 ms and the old-stream barrier opened
7 s after the fault marker. Three blocks rotated through a no-restart
control, a restart with empty Redis state and a restart with the append-only
file (AOF) retained using `appendfsync always`. The restart arms killed the
Redis process and restarted the container on the same host.

An empty restart lost all 40 old leases and the backend peaked at 80 live
streams in all three trials, exceeding the limit for 3.115–3.118 s.
Retaining AOF restored all 40 old leases with their original deadlines and
the observed peak stayed at 40 in all three trials. Those AOF trials
still recorded 25–30 HTTP 503 responses during recovery.

Peak counts concurrent live streams at the backend. Excess is peak minus
the global limit, and time above the limit is the total duration for
which the observed live-stream count exceeded 40.

| Condition | Trial | Limit | Peak live streams | Excess streams | Time above limit (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| control | 1 | 40 | 40 | 0 | 0.000 |
| control | 2 | 40 | 40 | 0 | 0.000 |
| control | 3 | 40 | 40 | 0 | 0.000 |
| empty-restart | 1 | 40 | 80 | 40 | 3.115 |
| empty-restart | 2 | 40 | 80 | 40 | 3.118 |
| empty-restart | 3 | 40 | 80 | 40 | 3.117 |
| retained-aof | 1 | 40 | 40 | 0 | 0.000 |
| retained-aof | 2 | 40 | 40 | 0 | 0.000 |
| retained-aof | 3 | 40 | 40 | 0 | 0.000 |

The result applies to this same-host Redis process restart, mock workload
and fault schedule. It does not establish behavior under host loss,
failover or a production serving load.

[Sanitized trial summary](summary.json) · [Checksums](SHA256SUMS)
