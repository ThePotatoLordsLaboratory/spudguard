#!/usr/bin/env bash
# Local software-only proof. Build debug spud-execd/spud-console and the
# bridge_lifecycle integration test via sg-cargo first. No host writes or TLS.
set -euo pipefail
P=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../../.." && pwd)
BIN=$P/rust/target/quarantine-ready/debug
WORKER=${1:?pass the absolute bridge_lifecycle test executable from the cargo receipt}
[[ $WORKER == /* && -x $WORKER && -f $WORKER ]] || exit 2
exec unshare --map-auto --map-root-user -Urnm bwrap \
    --unshare-pid --unshare-net --ro-bind /usr /usr \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --proc /proc --dev /dev --perms 1777 --tmpfs /tmp --dir /run --dir /etc \
    --ro-bind "$WORKER" /worker \
    --ro-bind "$BIN/sg-approval" /frontend --ro-bind "$BIN/sg-verify" /verify \
    --ro-bind "$P/rust/crates/spud-execd/tests/netns/passkey-frontend.py" /proof-root \
    -- /usr/bin/python3 /proof-root
