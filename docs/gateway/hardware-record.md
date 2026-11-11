# Pi gateway setup

10 November 2026 — INDS-36

We configured the Pi to forward traffic between the router and a separate Wi-Fi
access point. Internet access worked from a phone and still worked after reboot.
The INDS monitoring and security services are not installed yet.

## Hardware

- Raspberry Pi 4 Model B, 4 GB RAM
- SanDisk 128 GB microSD with Raspberry Pi OS Lite 64-bit (Debian 13 Trixie)
- USB Ethernet adapter: TIH Corp `38a2:0153`, using the `rndis_host` driver
- Dual-band repeater in wired AP mode
- Two Ethernet cables

The Pi runs kernel `6.18.50+rpt-rpi-v8` and NetworkManager 1.52.1.
This test used the home NUMERICABLE router. The later Freebox setup still needs
checking at that location.

## Connections

```text
Router LAN -> USB Ethernet adapter on Pi -> Pi built-in Ethernet -> AP -> Phone
```

The USB adapter goes in a **black USB 2.0 port**. The AP uses Ethernet as its
uplink, not a wireless connection to the router.

## Configuration

We installed the OS with Raspberry Pi Imager, set the hostname to `inds-pi`,
created the `adam` account, and enabled Wi-Fi and SSH. We then set up the repeater
in AP mode with separate test Wi-Fi names and a password.

On the Pi, we created these NetworkManager profiles:

| Profile | Interface | Purpose | Start automatically |
| --- | --- | --- | --- |
| `inds-bridge` | `br-inds` | Bridge between the wired ports | Yes |
| `inds-router-port` | `eth1` | USB adapter facing the router | Yes |
| `inds-ap-port` | `eth0` | Built-in Ethernet facing the AP | Yes |
| Existing Wi-Fi profile | `wlan0` | SSH access to the Pi | Yes |
| `netplan-eth0` | Original Ethernet profile | Kept for recovery | No |

The bridge has no IP address: `ipv4.method` and `ipv6.method` are both `disabled`.
Wi-Fi handles management access separately. The router provides addresses and
internet routing for the AP's clients; the Pi does not run NAT or a DHCP server.
STP is enabled, so allow about 40 seconds for the ports to start forwarding.
These settings disable host addressing on the bridge, not IPv6 traffic passing
through it. IPv6 connectivity has not been tested.

The commands and configuration template are in [setup](setup.md). We backed up
the original network settings to `/root/inds-network-backup/` before changing
them. That private backup contains the original settings, not the final bridge.

## USB issue during setup

The adapter initially worked in a blue USB 3.0 port, then disconnected. Kernel
logs showed RNDIS timeouts and an xHCI USB controller failure (`HC died`).
The exact cause is still unknown. An earlier loss of SSH access had no saved
logs, so we cannot confirm whether it had the same cause.

We unplugged the adapter, rebooted, and tested it in a black USB 2.0 port. It
worked there without further errors during our tests. Keep using that port until
we resolve the USB 3.0 issue. Reported USB bus speed does not establish Ethernet
speed; the adapter does not expose its link speed through `ethtool`.

We also enabled persistent system logs and used temporary five-minute bridge
rollback timers while testing. The timers were stopped before the final reboot.

## What we tested

- Both `eth0` and `eth1` reached `forwarding` on `br-inds`.
- The phone browsed through the AP with mobile data turned off.
- It received `192.168.0.17/24`, with router `192.168.0.1`.
- Wi-Fi SSH worked at the Pi's then-current address, `192.168.0.13`.
- Browsing continued during the short stability test, with no matching USB errors
  in the following 15-minute log check.
- After `sudo reboot`, both bridge ports started automatically, SSH recovered,
  and phone browsing worked again.

The AP-facing Ethernet link negotiated 100 Mbps/full duplex. We have not measured
throughput or compared latency against a direct connection. Longer load tests,
IPv6, and the actual INDS ON/OFF and security features still need testing.

See [shutdown and reconnect](shutdown-reconnect.md) for packing away the setup
and using it again.
