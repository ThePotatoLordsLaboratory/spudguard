"""Stage A4 write domains for the namespace harness, mirroring the units' ReadOnlyPaths=.

sg-apply and sg-guardian refuse (verifier_custody_not_separated) when they can
write the verifier's directories, and sg-verify (also as the passkey-submit
relay) refuses (applier_custody_not_separated) when it can write the
applier's. sg-notify writes only notifications/ and refuses when it can write
either domain. A real-UID harness role therefore gets the same read-only mounts
as its unit. Because every role shares the service UID, only a read-only mount
(EROFS) counts as separation; a 0500 directory of the same owner does not.
"""
VERIFIER = ('nonces', 'authority', 'totp', 'documents', 'confirmations', 'one-key-counters',
            'passkey-counters', 'printed-recovery', 'replacements')
APPLIER = ('intents', 'plans', 'claims', 'breaker')
# Required directories (their units mount them without `-`).
VERIFIER_REQUIRED = ('nonces', 'authority', 'documents', 'confirmations')
APPLIER_REQUIRED = ('intents', 'plans')
# Directories a fresh harness state tree pre-creates for the Stage A4 domains,
# until spudctl install-node creates them.
STAGE_A4_DIRS = ('confirmations', 'claims')


def foreign(role):
    """The directories `role` must not be able to write."""
    if role in ('sg-verify', 'passkey-submit'):
        return APPLIER
    if role in ('sg-apply', 'sg-guardian'):
        return VERIFIER
    if role == 'sg-notify':
        return VERIFIER + APPLIER
    raise ValueError(role)


def binds(role, state, inside):
    """bwrap arguments that mount the other role's existing directories read-only."""
    out = []
    for name in foreign(role):
        if (state / name).is_dir():
            out += ['--ro-bind', str(state / name), f'{inside}/{name}']
    return out
