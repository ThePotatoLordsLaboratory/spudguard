# libnftables 1.1.3 namespace captures

`lease-readback.json` is the retained real six-second lease readback.
`meter-dhcp.json` and `meter-tel.json` are real packet-created dynamic elements,
queried through libnftables 1.1.3 (not generated JSON or a version-label edit).
Capture ran in a disposable user/network namespace with a bridge and veth peers;
DHCP broadcast and allowed telemetry TCP packets populated the sets.
Meter files contain only the local example interface name, limits and timers;
no host inventory, addresses or credentials are present.

The timed lease keys/verdicts and meter val/expires/limit objects match 1.1.7.
1.1.3 omits meter set `count`; 1.1.7 includes it. The decoder accepts absence,
and validates an emitted count against the actual element array. Handles and
remaining lifetime are capture-dependent. Qualification digest pins remain
specific to each reviewed static dump; these fixtures grant no install authority.
