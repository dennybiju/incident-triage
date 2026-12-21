# Data

Everything here is **simulated**.

- `assets.json`: made-up inventory of a small clinic network with criticality 1 to 5.
- `threat_intel.json`: made-up reputation list. Addresses come from the RFC 5737 documentation ranges
  (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) and domains end in `.example`, so none is a real indicator.
- `samples/*.jsonl`: demo alert feeds (copies of dev scenarios D1, D3, D4, D6).
- `../eval/*.json`: dev and test scenarios, with the expected answers. Written by the project author.

Alert format (one JSON object per line): `id`, `ts` (ISO time), `source`, `host`, `signature`, `severity` (0 to 10),
optional `user`, optional `details`.
