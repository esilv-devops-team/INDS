# INDS gateway

This directory contains gateway collectors, firewall helpers, and inline bridge
templates. A separate access point provides guest Wi-Fi in both deployments.

- [Inline bridge](../docs/gateway/setup.md) — the Pi bridges two Ethernet ports.
  The upstream router provides guest DHCP and internet routing.
- [Routed gateway](../docs/gateway/routed-deployment.md) — the Pi provides
  guest DHCP and routes/NATs a separate guest subnet to the upstream router.
  The [hardware baseline](../docs/INDS_Hardware_Network_Setup_Report.docx)
  records the original routed network tests.

| Location | Purpose |
| --- | --- |
| `config/bridge.nmcli.example` | Reviewed, manual NetworkManager command template |
| `scripts/inspect-network.sh` | Read-only Linux network inventory |
| [INDS-42](../docs/INDS-42.md) | Run the passive traffic metadata collector |
| [INDS-37](../docs/INDS-37.md) | Check and install the bridge firewall |
| `../docs/gateway/setup.md` | Hardware, provisioning, activation, and recovery |
| `../docs/gateway/verification.md` | Acceptance checks and measurement record |

Use the guide for the selected deployment. Templates are not automatically
installed or executed. Store machine-specific notes and generated configurations
in ignored `gateway/local/`; never commit credentials or network captures.

Keep responsibilities separate:

- The host network configuration owns forwarding in either deployment.
- Collectors observe traffic independently of forwarding.
- Backend services own persistence, incident state, and administrator approval.
- The dedicated INDS firewall table owns bridge response rules. Forwarding and
  unrelated firewall tables remain under the host's control.

The inline bridge checklist tracks its own hardware acceptance separately from
the routed baseline.
