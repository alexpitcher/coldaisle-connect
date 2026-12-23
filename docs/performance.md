# Latency

**Status:** dated measurements, 23 December 2026. Local to the deployed gateway; hosted figures are not measured here.

| Path | Result |
|---|---|
| Inventory reads, 10 serial calls each | p50 about 55 to 200 ms |
| One provider's event list | about 3 s, all of it in the provider |
| 16 concurrent reads | 4.8 s wall clock, no errors |
| Full tool listing | about 1.5 s |

`connect__metrics` reports recent p50, p95 and maximum by tool and by stage (queue, connect, discover,
prepare, dispatch, readback). `scripts/smoke.py` times discovery, denied calls and reads from any
client position, including through a tunnel, and writes nothing.

Writes to one device queue behind each other; other devices are unaffected. A write that takes longer
than `write_wait_seconds` answers `running` with its operation ID.
