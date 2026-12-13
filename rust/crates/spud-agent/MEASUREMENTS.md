# Measuring sensor overhead

Use a representative event rate and include every helper in the service cgroup.
The design target is **32,000,000 bytes of combined resident memory** and **0.5 CPU core on average**.
A service limit, configured recorder size or allocation bound cannot demonstrate a measured fit.

1. Record the build, configuration, sample interval and load. Start with a steady period.
2. Measure the sum of resident bytes for the sensor and its concurrent helpers. Report peak and steady values separately. Shared pages may be counted more than once.
3. Divide the change in cumulative CPU seconds by elapsed wall seconds to get average cores.
4. Repeat during catch-up, journal rotation and an authorized recorder read. Record missed events, gaps or restart failures alongside the resource sample.
5. If black-box recording or readout exceeds the target, keep the measured cause with the result. Review the release before changing any service limit.

The cgroup’s memory accounting includes other charges such as page cache.
[Setup and measurement commands](../../../docs/public/GETTING-STARTED.md#check-its-resource-use) show where to begin.
No hardware-specific performance result is implied.
