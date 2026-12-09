# System workflow

This is the current operating workflow for the INDS gateway and dashboard.

## Operating cycle

1. **ON:** an administrator enables monitoring in the dashboard.
2. **Discover:** collect device observations and update the inventory; refresh periodically.
3. **Monitor:** collect traffic metadata continuously.
4. **Detect:** run local rules; continue monitoring when nothing suspicious is found.
5. **Analyze:** persist findings as incidents; when configured, DeepSeek assists analysis and recommends responses.
6. **Authorize:** the backend checks explicit administrator approval.
7. **Respond:** the Pi executes an authorized action, records its result, and continues monitoring.

```mermaid
flowchart TD
    ON[Monitoring ON] --> DISCOVERY[Device discovery and inventory]
    DISCOVERY --> MONITOR[Continuous monitoring]
    MONITOR -. Periodic discovery .-> DISCOVERY
    MONITOR --> ENABLED{Monitoring enabled?}
    ENABLED -->|Yes| DETECT[Local detection]
    DETECT --> THREAT{Threat detected?}
    THREAT -->|No| MONITOR
    THREAT -->|Yes| INCIDENT[Persist and manage incident]
    INCIDENT --> AI[DeepSeek analysis and recommendations]
    AI --> APPROVED{Response authorized?}
    APPROVED -->|Yes| RESPONSE[Gateway executes and reports result]
    APPROVED -->|No| MONITOR
    RESPONSE --> MONITOR
    ENABLED -->|OFF| STOP[Stop monitoring and analysis]
    STOP --> CLEAR[Remove INDS-managed restrictions]
    CLEAR --> KEEP[Preserve inventory, incidents, and logs]
    KEEP --> CONNECTIVITY[Independent Ethernet forwarding continues]
```

## Data and control boundaries

- Gateway collectors provide observations; detection returns findings.
- Backend services own persistence and incident state. Other components do not open the database.
- The dashboard reads data and submits administrator commands through FastAPI.
- DeepSeek is advisory: it does not execute commands or authorize its own recommendations.
- Commit database work before network calls; record execution results separately.
- Local detection and gateway connectivity must not depend on DeepSeek availability.

## OFF, watch-only capture, and restart

Turning monitoring OFF stops protection capture and detection, cancels pending
responses, and reconciles INDS-managed blocks when enforcement is enabled.
History stays in SQLite. The analysis worker cancels queued work for ended runs
and discards results that arrive after the run ends. A request already sent to
DeepSeek can still complete. Cleanup failures are reported.

An administrator can separately start a display-only watch from Live Network
while monitoring is OFF. It keeps recent packet headers in memory. It does not
create incidents, update traffic history, submit AI analyses, or apply blocks.
The watch ends after two minutes without packet polling, ten minutes total,
when manually stopped, or when protection starts.

A fresh database starts with monitoring OFF. On service startup, INDS closes
an interrupted run and reconciles managed blocks. If monitoring was left ON
and recovery succeeds, it opens a fresh run. Explicit OFF persists. A watch
session does not survive restart.

Host forwarding remains independent of the application. Kernel firewall rules
can outlive the process, so startup reconciles the managed rules. A Pi reboot
can interrupt connectivity.

See the [gateway acceptance checklist](gateway/off-contract.md) and
[live traffic guide](INDS-87.md).
