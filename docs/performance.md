# Latency

**Status:** dated measurements. Local figures 23 December 2026; hosted figures 24 December 2026.

| Path | Result |
|---|---|
| Inventory reads, 10 serial calls each | p50 about 55 to 200 ms |
| One provider's event list | about 3 s, all of it in the provider |
| 16 concurrent reads | 4.8 s wall clock, no errors |
| Full tool listing | about 1.5 s |

## Hosted client

Sequential calls from a hosted client, gateway time from `connect__metrics` (milliseconds). No timeouts.

| Call | Samples | p50 | p95 |
|---|---|---|---|
| Single-entity read | 13 | 47 | 61 |
| Device list, two controller profiles | 3 each | 123 / 186 | 162 / 349 |
| Lightweight write, on / off | 2 each | 61 / 49 | 62 / 53 |
| Denied read | 3, all refused | not listed separately | not listed separately |
| First read after a restart | 1 | 56 | - |
| CI trigger and status | 5 | 56 to 98 | - |

End to end, as the client saw it: 5.5 s for the first read after a restart, then 2.2 to 2.4 s (3 samples).
Over 98% of that time is outside the gateway: the hosted client, its tool infrastructure and the tunnel.
Waiting for a person to approve a write is also outside it, and can take as long as they do. No
multi-minute delay was reproduced. Sample counts are small; treat these as indicative.

## Budgets

| Path | Budget |
|---|---|
| Gateway, read or lightweight write | p95 under 1 s, provider time included |
| Hosted end to end, excluding approval | under 10 s |
| Slow write | answers `running` with an operation ID after `write_wait_seconds` |

`connect__metrics` reports recent p50, p95 and maximum by tool and by stage (queue, connect, discover,
prepare, dispatch, readback). `scripts/smoke.py` times discovery, denied calls and reads from any
client position, including through a tunnel, and writes nothing.

Writes to one device queue behind each other; other devices are unaffected. A write that takes longer
than `write_wait_seconds` answers `running` with its operation ID.
