# Optional model review

The manager can collect and retain cases without any model. Keep this configuration for an
initial trial. Read the [review roles and data boundaries](../../../docs/AI-LAYERS-ARCHITECTURE-COMPARISON.md)
before configuring inference.

## Call controls

1. Choose the profile and provider. Device sign-in, connection verification and model qualification
   answer different questions. Use synthetic evidence when checking a new connection.
2. Review the calling process’s permissions. The [manager unit](units/spudguard-shadow.service)
   cannot contact an IP service, even one listening on host loopback. The console has
   [separate bridge settings](../../../docs/public/CONFIGURATION.md#console-bridges-and-egress).
3. Configure `[review]` in the site file. The hourly limit is `max_per_hour`, from 0 to 120.
   Zero disables calls. A budget alone is insufficient. Validate the permit file and its freshness,
   the permitted workload and the [profile requirements](LIVE-ARCHITECTURE.md#qualifying-a-model).
4. Supply the reviewed model configuration to `spudd follow` with `--models`. The spacing
   and maximum wait options default to 30 and 900 seconds. Do not set an hourly limit on
   the command line. The manager rejects that option.
5. Check the health record and inspect an actual review outcome. Incomplete or unavailable
   reviews are evidence gaps. They cannot authorize actions.

The verdict contract determines which fields a reviewer may return. Version 1 is the default.
The [version 2 contract](../../../docs/VERDICT-CONTRACT-V2.md) applies only to sites that select it. Keep optional playbooks in shadow and containment off. A model cannot grant
itself permission or supply a human approval.
