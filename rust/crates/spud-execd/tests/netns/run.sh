#!/usr/bin/env bash
# Actual-binary disposable bridge Q2 integration.
# Every nft mutation runs in a fresh unshare -Urn; host commands are list-only.
set -euo pipefail
P=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../../.." && pwd)
SELF=$P/rust/crates/spud-execd/tests/netns/run.sh
# SPUDGUARD_REQUEST_ONLY=1 selects the real-terminal, socket lease command proof.
# SPUDGUARD_RECOVERY_ONLY=1 selects the real-terminal recovery proof.
# SPUDGUARD_SSH_KEY_ONLY=1 selects the throwaway plain-key lifecycle in real-uid.
# Add SPUDGUARD_SIGNED_REQUEST=1 to a key or two-codes profile to prove the operator lease commands.
# SPUDGUARD_SIGNED_REQUEST=relay with the SSH key profile proves the passkey hand-off to the applier.
# SPUDGUARD_SIGNED_REQUEST=recovery with the two-codes profile proves printed recovery of a lost approver.
MODE=${1:-debug}
if [[ $MODE == --inside ]]; then MODE=${2:-debug}; fi
[[ $MODE == debug || $MODE == release || $MODE == real-uid || $MODE == crash ]] || { echo "usage: run.sh [debug|release|real-uid|crash OP INDEX]" >&2; exit 2; }
BIN=$P/rust/target/quarantine-ready/debug
if [[ ${1:-} != --inside ]]; then
    HOST_NET=$(readlink /proc/self/ns/net)
    HOST_USER=$(readlink /proc/self/ns/user)
    export HOST_NET HOST_USER
    # Serialises the list-only host inspection. SPUD_NETNS_OUT selects another output directory.
    HOST_CHECK_LOCK=${SPUD_NETNS_OUT:-$P/rust/target/quarantine-ready}/netns-host-check.lock
    mkdir -p -- "$(dirname -- "$HOST_CHECK_LOCK")"
    host_check() {
        local tables
        if ! tables=$(nft list tables 2>/dev/null); then
            # List-only. Refuse the harness if the host cannot be inspected.
            tables=$(flock "$HOST_CHECK_LOCK" sudo -n /usr/bin/nft list tables) || {
                echo "host table inspection unavailable; refusing harness" >&2
                return 1
            }
        fi
        if [[ $tables == *spudguard* ]]; then
            echo 'FAIL: host has a spudguard table' >&2
            return 1
        fi
        echo 'host nft list tables: no spudguard table'
    }
    host_check
    set +e
    if [[ $MODE == real-uid ]]; then
        unshare --map-auto --map-root-user -Urn "$SELF" --inside "$MODE" "${@:2}"
    else
        unshare -Urn "$SELF" --inside "$MODE" "${@:2}"
    fi
    result=$?
    set -e
    host_check || exit 1
    exit "$result"
fi
[[ $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(readlink /proc/self/ns/user) != "$HOST_USER" ]]
[[ $(id -u) == 0 ]]
for role in sg-verify sg-apply sg-guardian; do
    [[ -x $BIN/$role ]] || { echo "build required: $role" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SPUDGUARD_NETNS_TEST=1
for role in sg-verify sg-apply sg-guardian; do
    release=$P/rust/target/quarantine-ready/release/$role
    [[ -x $release ]] || { echo "release build required: $role" >&2; exit 1; }
    set +e
    "$release" --netns-test "$work" init > "$work/release.out" 2> "$work/release.err"
    result=$?
    set -e
    [[ $result == 2 ]] && rg -q '^test_profile_refused$' "$work/release.err" || exit 1
    echo "PASS: release $role refuses debug test profile with env guard enabled"
done
python3 "$P/rust/crates/spud-execd/tests/netns/release-no-failure-points.py" "$P/rust/target/quarantine-ready/release" "$work"
nft -f "$P/rust/crates/spud-execd/src/bridge_assets/static.nft"
ip link add vmbr0 type bridge
ip link set vmbr0 up
for pair in 'tap9901i0 guest0' 'tap9902i0 neighbour0' 'uplink0 outside0'; do
    read -r port peer <<< "$pair"
    ip link add "$port" type veth peer name "$peer"
    ip link set "$port" master vmbr0
    ip link set "$port" up
    ip link set "$peer" up
done
if [[ $MODE == crash ]]; then
    python3 "$P/rust/crates/spud-execd/tests/netns/crash.py" "$BIN" "$work" "$3" "$4"
    nft destroy table bridge spudguard_contain
    exit 0
fi
if [[ $MODE == release || $MODE == real-uid ]]; then
    if [[ $MODE == real-uid ]]; then export SPUDGUARD_REAL_UID=1; fi
    python3 "$P/rust/crates/spud-execd/tests/netns/release.py" "$P" "$work"
    nft destroy table bridge spudguard_contain
    echo 'PASS: release real-config TOTP lifecycle and refusal ladder; namespace table removed'
    exit 0
fi
python3 "$P/rust/crates/spud-execd/tests/netns/lifecycle.py" "$BIN" "$work"
nft destroy table bridge spudguard_contain
if nft list tables | rg -q spudguard; then exit 1; fi
echo 'PASS: full actual-binary bridge Q2 namespace lifecycle'
