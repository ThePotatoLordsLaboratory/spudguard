#!/usr/bin/env bash
# Remove only the chosen role's unchanged files. Preserve data by default.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH
here=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec bash "$here/install-spudguard.sh" --uninstall "$@"
