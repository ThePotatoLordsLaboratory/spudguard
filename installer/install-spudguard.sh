#!/usr/bin/env bash
# Keep both entrypoints, install_payload.py, verify_release_tarball.sh and allowed_signers together.
# Authenticate the toolkit separately, then run with bash. No online bootstrap.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH
here=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec python3 -I -B "$here/install_payload.py" "$@"
