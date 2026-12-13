# Review a skill, plugin or MCP tool descriptor

Use `spudctl capability-review` on a descriptor you captured before loading a candidate.
It compares declarations and tool schemas locally. The report covers the supplied JSON.
Package contents, runtime behavior, actual network destinations and signature verification
require separate evidence.

```text
spudctl capability-review --input /absolute/bundle.json
spudctl capability-review --input /absolute/bundle.json --policy /absolute/policy.json --baseline /absolute/earlier-bundle.json --receipts /absolute/receipts
```

Supply each flag once. Input files must be regular, owner-readable and owner-only, with a single
hard link, in an owner-only directory. Modes 0400 and 0600 are suitable. Each document has a 256 KiB
limit, eight levels of nesting and integer-only JSON numbers. The parser refuses
duplicate keys, unknown descriptor fields and duplicate tool names. Each permission
group and the tool inventory can contain up to 64 entries.

## Capture format

```json
{
  "schema": "spudguard.capability-review.input.v1",
  "kind": "mcp_server",
  "name": "catalog",
  "version": "1.0",
  "source_origin": "local/catalog",
  "provenance": {"signed": false, "signer_ref": null, "artifact_sha256": null},
  "declared_permissions": {
    "tools": ["lookup"], "network_hosts": [], "read_paths": ["/srv/catalog"],
    "write_paths": [], "env_vars": [], "exec_commands": []
  },
  "tools": [{"name": "lookup", "description": "Look up a local record.", "input_schema": {"type": "object"}}],
  "instruction_text": null
}
```

Other supported kinds are `skill` and `plugin`. The source origin is a stable label.
The reviewer examines the instruction text and top-level tool descriptions for literal
HTTP(S) host references, concealment characters and a short list of instruction markers.
Human review determines their meaning. Tool schemas are bound by digest. Arbitrary
Markdown, source code and vendor manifest formats require an explicit capture step.

## Independent policy and drift

```json
{
  "schema": "spudguard.capability-review.policy.v1",
  "allowed": {
    "tools": ["lookup"], "network_hosts": [], "read_paths": ["/srv/catalog"],
    "write_paths": [], "env_vars": [], "exec_commands": []
  },
  "blocked_paths": ["/srv/catalog/private"], "require_signed": false, "max_tools": 1
}
```

Path permissions describe subtrees. A declared subtree must fit inside an allowed
prefix. Overlap in either direction with a blocked path produces a finding. For example,
the example descriptor's permission for all of `/srv/catalog` overlaps the policy's
private subtree. Paths are compared lexically on component boundaries. Other
allowlists use exact strings. A signature requirement always calls for independent
verification, even when the descriptor claims a signature.

Use an earlier captured descriptor of the same name, kind and origin as the baseline.
Adding a permission or changing a tool's name, description or input schema produces a
drift finding. The comparison also flags changed instructions and artifact pins. Reordering the tool inventory keeps the same toolset digest. Exact input
bytes, canonical input and the independent policy and baseline inputs are bound in
the report. Findings identify fields and array positions without printing captured text.

## Interpreting a result

| Exit | Meaning |
|---|---|
| 0 | Review completed with zero static findings. Human review is still required. |
| 3 | Review completed and produced findings to inspect. |
| 2 | Review refused. The output includes a reason code. |

The default output is canonical JSON on stdout. Supply an existing owner-only
`--receipts` directory to append the input and canonical report digests to a SpudGuard
receipt chain. `spudctl receipts-verify DIRECTORY` verifies that chain. A completed
review grants no installation, execution or approval authority.
