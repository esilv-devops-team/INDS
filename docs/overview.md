# INDS overview

INDS protects one Wi-Fi network using a Raspberry Pi 4B (4 GB) as its gateway.
It discovers devices, monitor activity, detect threats, assist incident
analysis with DeepSeek, and applies authorized security responses.

## Network architecture

Both deployments place the Pi on the path from the wired guest access point to
the upstream network. In the [inline bridge](gateway/setup.md) design, the Pi
bridges its Ethernet ports and the upstream router owns guest DHCP and routing.
In the [routed deployment](gateway/routed-deployment.md), the Pi owns the guest
subnet, serves DHCP, and routes/NATs guest traffic to the upstream router.

The [hardware baseline](INDS_Hardware_Network_Setup_Report.docx) records routed
forwarding, DHCP, NAT and manual discovery tests. It predates the application
deployment. The inline bridge has a separate [verification checklist](gateway/verification.md).
In either design, AP-local traffic may bypass the Pi, and HTTPS remains encrypted.

## Components

| Component | Responsibility |
| --- | --- |
| Gateway | Independent Ethernet bridging, discovery observations, traffic collection, approved action execution |
| FastAPI backend | Coordination, inventory, incidents, authorization, database access |
| Local detection | Analyze observations and return findings |
| DeepSeek | Cloud-based analysis and response recommendations |
| React dashboard | Administrator views and controls through the backend API |
| SQLite | Local persistence using SQLAlchemy and Alembic |

## Repository

| Location | Contents |
| --- | --- |
| `gateway/config/`, `gateway/scripts/` | Host network templates and inspection helpers |
| `backend/api/` | HTTP endpoints |
| `backend/services/` | Application logic |
| `backend/database/` | Configuration, models, sessions, migrations, generated SQL |
| `detection/rules/` | Detection algorithms, independent of persistence |
| `frontend/src/`, `frontend/public/` | React application and assets |
| `tests/unit/`, `tests/integration/` | Logic, API, persistence, and migration tests |
| `docs/` | Overview, database guide, operational workflow |
| `.github/workflows/` | CI checks |

Local runtime data lives in data/. The issue-numbered documents and progress/
retain project history.

## Implementation status

The dashboard includes device inventory and topology, monitoring controls,
Live Network, per-device live traffic, incident investigation, response
approval, statistics, and gateway health. Protect mode collects observations,
runs local detection, and stores incident and traffic history. Administrators
can start a separate display-only watch while protection is OFF. DeepSeek is
optional, and gateway enforcement requires explicit configuration and approval.

See the [operating workflow](workflow.md) and [live traffic guide](INDS-87.md)
for behavior and limitations. The project targets one Pi and one protected network.
