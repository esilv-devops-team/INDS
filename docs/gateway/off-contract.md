# Monitoring OFF acceptance contract (INDS-38)

The [operating workflow](../workflow.md) describes the current OFF, watch-only,
and restart behavior. This checklist covers hardware verification.

- Check client DHCP, DNS, HTTPS, and probe continuity with the application
  absent, stopped, and crashed. Record forwarding recovery after a Pi reboot.
- Turn OFF with an approved block and pending work. Verify rule removal, history
  retention, and cleanup error reporting. Old approvals must not be reapplied.
- Start a display-only watch while OFF. Verify that it does not persist packet
  summaries, run detection, submit AI requests, or enforce new blocks.
- Restart with monitoring ON and verify recovery creates a fresh run. Restart
  with monitoring explicitly OFF and verify it stays OFF. A watch should not
  resume after restart.

Kernel rules can survive a process crash until reconciliation. Traffic between
clients on the same AP may bypass the monitored interface.
