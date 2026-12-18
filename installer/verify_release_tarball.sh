#!/usr/bin/env bash
# Authenticate one Linux release archive. No network, extraction or execution.
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
unset CDPATH

usage() {
    cat <<'USAGE'
Usage: bash verify_release_tarball.sh --archive PATH --allowed-signers PATH [--identity PRINCIPAL]
Place SHA256SUMS and SHA256SUMS.sig next to the archive in a private directory.
Keep the independently authenticated, single-principal allowed_signers file outside it.
USAGE
}
die() { printf 'Verification refused. %s\n' "$1" >&2; exit 1; }
archive='' signers='' identity=''
while (($#)); do
    case $1 in
        --help|-h) usage; exit 0 ;;
        --archive|--allowed-signers|--identity)
            (($# >= 2)) && [[ -n $2 ]] || die 'Missing argument.'
            case $1 in
                --archive) [[ -z $archive ]] || die 'Repeated archive.'; archive=$2 ;;
                --allowed-signers) [[ -z $signers ]] || die 'Repeated signers.'; signers=$2 ;;
                --identity) [[ -z $identity ]] || die 'Repeated principal.'; identity=$2 ;;
            esac
            shift 2 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[[ -n $archive && -n $signers ]] || { usage >&2; exit 2; }
[[ $archive != *[[:cntrl:]]* && $signers != *[[:cntrl:]]* && $identity != *[[:cntrl:]]* ]] || die 'Invalid path.'
name=${archive##*/}
version='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?'
[[ $name =~ ^spudguard-($version)-(x86_64|aarch64)-unknown-linux-gnu\.tar\.gz$ ]] ||
    die 'Expected a versioned SpudGuard GNU/Linux archive.'
[[ ${#BASH_REMATCH[1]} -le 64 ]] || die 'Invalid release version.'
for file in "$archive" "$signers"; do
    [[ -f $file && ! -L $file && -s $file ]] || die 'Expected a nonempty regular file.'
done
trusted=$(realpath -e -- "$signers")
dir=$(realpath -e -- "$(dirname -- "$archive")")
[[ $dir != / && $trusted != "$dir/"* ]] || die 'Keep the trusted key outside the download directory.'

# Verify and parse the very same bytes, even if an adjacent file is replaced.
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/spud-check.XXXXXXXXXX")
tmp=$(realpath -e -- "$tmp")
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd -P -- "$dir"
[[ -f ./$name && ! -L ./$name && -s ./$name ]] || die 'Missing or unsafe archive.'
for file in SHA256SUMS SHA256SUMS.sig "$trusted"; do
    [[ -f $file && ! -L $file && -s $file ]] || die 'Missing or unsafe signature, checksum list or signer file.'
    [[ $(stat -c %s -- "$file") -le 1048576 ]] || die 'Oversized verification input.'
done
cp -- SHA256SUMS SHA256SUMS.sig "$tmp/"
cp -- "$trusted" "$tmp/allowed_signers"
sig=$tmp/SHA256SUMS.sig
sums=$tmp/SHA256SUMS
keys=$tmp/allowed_signers
expected=$(awk '!/^[[:space:]]*(#|$)/ {n++; key=$1} END {if (n!=1) exit 1; print key}' "$keys") ||
    die 'Use exactly one independently authenticated signer.'
[[ $expected =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@+-]*$ ]] || die 'An exact principal is required.'
[[ -z $identity || $identity == "$expected" ]] || die 'Unexpected principal.'
signer=$(ssh-keygen -Y find-principals -f "$keys" -s "$sig") || die 'Untrusted signer.'
[[ $signer == "$expected" ]] || die 'Unexpected signing key.'
ssh-keygen -Y verify -f "$keys" -I "$signer" -n spudguard-release -s "$sig" < "$sums" ||
    die 'Bad release signature.'

# Accept only the builder's two-space text format. Never pass other rows to sha256sum.
# A malformed, missing or repeated row fails even if the first digest was correct.
awk -v f="$name" '
    length($1) != 64 || $1 ~ /[^0-9a-f]/ || NF != 2 ||
        $2 !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || $0 != ($1 "  " $2) || seen[$2]++ {bad=1}
    $2 == f {n++; row=$0}
    END {if (bad || n != 1) exit 1; print row}
' "$sums" | sha256sum --check --strict - || die 'Invalid checksum list or archive digest.'
