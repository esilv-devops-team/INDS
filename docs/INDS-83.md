# INDS-83 - Incident context for AI analysis

Before an incident goes to DeepSeek, INDS turns it into a structured JSON object
with `build_context(session, incident)` in `backend/services/ai_context.py`.
The same object is saved in `ai_analyses.input_summary_json` for inspection.
A stored input does not establish that the request reached DeepSeek.

## What is in the context

- `threat_type`, `severity`, `risk_score`, `status`, `occurrences`,
  `first_seen_at`, `last_seen_at`
- `source` and `target`
- `evidence`: the detection evidence of the rule (ports, limits, measured values)
- `device`: vendor, trusted or not, first seen, how long it was known before the
  incident, new device (< 60 min), other open incidents
- `traffic`: totals of the device from 10 minutes before the incident until its
  last finding, and its usual traffic per minute over the 24 hours before
- `previous_incidents`: the last 5 older incidents of the same device

The request includes incident evidence and aggregate traffic counts. It contains no raw packets or payloads.

## Private data

INDS pseudonymizes incident addresses and evidence before sending the summary.
The evidence cleaner recursively visits nested dictionaries, including
`evidence.latest_finding`. It replaces values under keys ending in `_ip` or `_mac`
and removes those suffixes. It omits scalar `hostname` fields in the dictionaries
it visits. Address references use the following labels:

| Address | Sent as |
|---|---|
| known device (by MAC or current IP) | `device-<id>` |
| access point (`INDS_MONITOR_AP_MAC`) | `access point` |
| unknown private IP | `lan host` |
| public IP | `external host` |
| unknown MAC | `unknown device` |
| `multiple` | `multiple targets` |

For example ARP spoofing evidence `sender_ip`, `expected_mac` and `claimed_mac`
become `sender`, `expected` and `claimed`, so the AI still sees which device
claims the address of which device.

The cleaner does not visit lists or scan arbitrary strings for identifiers.
Values under unrecognized keys can pass through unchanged. Future rules that
put addresses in lists or free text need explicit handling before that evidence
is shared. Stable device references, timestamps, vendor names and other
contextual details remain in the summary, so this is pseudonymization.

## Tests

`tests/integration/test_ai_context.py` covers port scan, ARP spoofing and
traffic spike incidents, incidents without a device, previous incidents and
address labels. It checks pseudonymization for supported fields, including a
nested latest finding.
