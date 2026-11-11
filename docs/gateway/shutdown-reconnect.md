# Shutdown and reconnect

The Pi and AP keep their saved configuration when powered off. No reinstall or
factory reset is needed next time.

## Pack away

1. In the Pi's SSH terminal, run:

   ```sh
   sudo poweroff
   ```

2. Wait at least 30 seconds and let microSD activity stop, then unplug Pi power.
   The red light can stay on after shutdown.
3. Unplug the AP and disconnect the Ethernet cables and USB adapter.
4. Leave the microSD in the Pi. Keep the board protected while stored.

Powering off the Pi stops internet access through the test AP. This is different
from the planned INDS OFF switch, which leaves forwarding running.

## Reconnect

With the Pi unpowered:

1. Put the USB Ethernet adapter in a **black USB 2.0 port**.
2. Connect router LAN -> USB adapter.
3. Connect Pi built-in Ethernet -> AP Ethernet port.
4. Keep the AP in wired **AP mode**, with no other uplink to the router.
5. Power the AP and Pi. Allow 2-3 minutes for startup.

On a laptop connected to the Pi's saved management Wi-Fi, open PowerShell:

```powershell
ssh adam@inds-pi.local
```

On the Pi, check:

```sh
bridge link show
ip -br address
```

Both `eth0` and `eth1` should show `forwarding` on `br-inds`. Wi-Fi provides the
Pi's management address; the bridge has none. IP addresses may change after
reconnection.

Connect a phone to the AP, turn mobile data off, and check that websites load.
If something fails, keep the Pi powered and check the logs before restarting.

## At a different location

The Ethernet bridge does not depend on the old router's subnet, but the Pi's
saved management Wi-Fi does depend on that location.

Before moving, plan how to reach the Pi on the new network. While SSH still
works, use `sudo nmtui` to add the destination Wi-Fi profile if its details are
known. Keep the existing profile saved and enter passwords privately. The new
connection can only be verified when that network is in range. Otherwise, arrange
a screen and keyboard or another tested management connection.

Reconnect the same cable layout, then verify SSH and phone internet access again.
Reconnecting restores the network foundation; INDS monitoring, detection, AI,
and response services still need to be deployed separately.
