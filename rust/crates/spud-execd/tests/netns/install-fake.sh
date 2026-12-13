#!/usr/bin/env bash
set -euo pipefail
mount --make-rprivate /
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ $* == show*defense-response-guardian.* ]]; then
    if [[ ${SG_TEST_LEGACY_ACTIVE:-0} == 1 ]]; then
        printf 'LoadState=loaded\nActiveState=active\nSubState=waiting\nMainPID=0\nTasksCurrent=0\nNRestarts=0\n'
        exit 0
    fi
    printf 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nTasksCurrent=0\nNRestarts=0\n'
    exit 0
fi
[[ $* == daemon-reload || $* == 'stop -- spudguard-node-install-deadman.timer' ]]
EOF
cat > "$work/systemd-run" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
while [[ $1 != /usr/bin/env ]]; do shift; done
target=${2#SPUDGUARD_INSTALL_ROOT=}
printf '%s\0' "$@" > "$target.deadman-argv"
EOF
# Runner clears its child environment: bake the observation into the fixture.
if [[ ${SG_TEST_LEGACY_ACTIVE:-0} == 1 ]]; then
    sed -i 's/ActiveState=inactive/ActiveState=active/' "$work/systemctl"
fi
chmod 700 "$work/systemctl" "$work/systemd-run"
mount --bind "$work/systemctl" /usr/bin/systemctl
mount --bind "$work/systemd-run" /usr/bin/systemd-run
if [[ ${3:-} == --rollback ]]; then
    mapfile -d '' -t argv < "$SPUDGUARD_INSTALL_ROOT.deadman-argv"
    "${argv[@]}"
else
    "$@"
fi
