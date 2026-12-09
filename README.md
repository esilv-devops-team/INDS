# INDS - Intelligent Network Detection & Response

INDS monitors a guest network through a Raspberry Pi 4B. It discovers devices,
detects threats locally, and provides a React dashboard for traffic, incidents,
DeepSeek-assisted analysis, and administrator-approved gateway responses.

**Team** Adam Hawash and Firas El Kheshen

## Run locally

Use Python 3.12+ (CI uses 3.12) and Node.js 22.13 or newer on the Node 22 line.
The submission checks ran with Python 3.13.7 and Node.js 22.14.0 on Windows.

From the repository root, create a virtual environment:

~~~sh
python -m venv .venv
~~~

Activate it with `source .venv/bin/activate` on Linux/macOS or
`.\.venv\Scripts\Activate.ps1` in PowerShell, then run:

~~~sh
python -m pip install -r backend/requirements-dev.txt
python -m alembic -c backend/database/alembic.ini upgrade head
python -m uvicorn backend.main:app --reload
~~~

The API listens on http://127.0.0.1:8000. In a separate terminal, from the
repository root:

~~~sh
cd frontend
npm ci
npm run dev
~~~

Open http://localhost:5173. With a fresh database, choose **First time? Create
the admin account** on the login screen and create your credentials. Keep this
initial setup on loopback or a private management connection. Use the same
account to sign in on subsequent visits. API documentation is available at
http://127.0.0.1:8000/docs.

The local setup lets you open the dashboard and run tests. To see packets, use
the configured Pi capture interface. Live Network shows traffic for that
interface, and each device page has a MAC-filtered live traffic panel.

## Optional DeepSeek analysis

Set `INDS_DEEPSEEK_API_KEY` in the backend process environment before starting
Uvicorn, or in the restricted service environment file on the Pi. Keep the key
outside the repository. `INDS_DEEPSEEK_MODEL` optionally overrides `deepseek-flash`.
Local detection and the dashboard work without a key. See the [AI configuration
guide](docs/INDS-48.md) and [incident data sent to DeepSeek](docs/INDS-83.md).

## Raspberry Pi deployment

Use Raspberry Pi OS on a Pi with two Ethernet interfaces and a separate guest
Wi-Fi access point. Configure the network and verify forwarding first. Install
backend and gateway dependencies, apply the database migrations, and configure
`INDS_MONITOR_INTERFACE` for the AP-facing port. Use a single backend process
with raw capture permission and read access to any discovery data it uses,
such as the DHCP lease file on a routed gateway. Keep firewall enforcement
disabled until its platform-specific configuration is verified.

- [Inline bridge](docs/gateway/setup.md) — the Pi bridges Ethernet between the
  AP and upstream router. The upstream router supplies DHCP and routing.
- [Routed gateway](docs/gateway/routed-deployment.md) — the Pi supplies DHCP
  on its own guest subnet and routes/NATs guest traffic upstream.

See the [gateway directory guide](gateway/README.md) for deployment artifacts
and the [sanitized hardware baseline](docs/INDS_Hardware_Network_Setup_Report.docx)
for the initial routed prototype evidence.

## Documentation and checks

- [Overview](docs/overview.md) and [workflow](docs/workflow.md)
- [Live Network and per-device traffic](docs/INDS-87.md)
- [Database](docs/database.md)
- [Contributor workflow](CONTRIBUTING.md)

From the repository root with the Python environment active:

~~~sh
python -m pytest
python -m alembic -c backend/database/alembic.ini check
python -m pip check
~~~

Run the frontend checks from `frontend/`.

~~~sh
npm run lint
npm run build
~~~

CI runs the Python suite with an 80% coverage minimum and runs frontend lint
and build.
