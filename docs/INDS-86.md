# INDS-86 - Live packet activity

INDS keeps the last packets seen on the monitored port in memory so the
dashboard can show the network live, like Wireshark
(`backend/services/live_traffic.py`).

## What is kept

Only header summaries of the last 500 packets: number, time, source and
destination MAC, IP and port, protocol, TCP flags, length and a short info
text (for example `51000 → 22 [SYN]` or `Who has 192.168.50.1? Tell
192.168.50.66`). The live feed stores no packet payloads or packet rows in SQLite. The packet buffer is lost when the service restarts. The number of packets per
second is kept for the last 60 seconds.

## Two modes

| Mode | When | What happens |
|---|---|---|
| `protect` | monitoring is ON | the existing capture also fills the live view, no second capture |
| `watch` | monitoring is OFF and the administrator starts the live view | a display-only capture: nothing is detected, saved, analysed or blocked |
| `off` | monitoring is OFF and no live view | nothing is captured |

The watch-only capture stops when nobody asked for packets for 2 minutes,
after 10 minutes total, when the administrator stops it, or when monitoring is
turned ON. It does not resume after service restart.

## Marks

Only packets captured while INDS is ON get marks:

- `incident_id`: the source device has an open incident in the current
  monitoring run.
- The API field named dropped marks a match against a currently active block
  for the packet source MAC, with a capture time at or after the recorded block
  application time. The UI shows **Block match**. The API does not observe
  individual firewall verdicts.

## API (administrator only)

- `GET /api/live?after=<number>`: mode, interface, seconds left for the watch
  capture, number of the last packet, the new packets (max 200 per call) and
  the packets per second of the last 60 seconds. Polling it keeps the watch
  capture alive.
- `POST /api/live/watch`: start the watch-only capture. 409 when INDS is ON,
  503 without `INDS_MONITOR_INTERFACE` or when the capture cannot be opened.
- `DELETE /api/live/watch`: stop it.

The optional mac query parameter filters rows by source or destination MAC.
The device view uses this filter. Uvicorn or proxy access logs can record the
request URL, including device MACs. Treat those logs as sensitive and restrict
access, redact query strings, or disable access logging as appropriate.

Each poll returns at most the newest 200 matching rows and advances to the
current feed cursor. Busy intervals or delayed polling can skip packet rows.
The global 60-second packet-rate series is counted separately at capture time.

## Tests

`tests/unit/test_live_traffic.py` (info text, buffer limit, packets per
second, watch capture start, stop, timeouts and errors) and
`tests/integration/test_live_api.py` (login, modes, marks, errors).
`test_monitoring_creates_incidents` checks that the monitoring capture fills
the live view.
