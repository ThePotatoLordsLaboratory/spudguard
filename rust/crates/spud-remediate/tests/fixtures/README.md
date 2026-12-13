# Synthetic offline fixtures

Every value here is invented. None of these files describes a real host, alert, case or file.

`persistence-retained.json` has the shape of a retained file-integrity case: case ID, rule
100766, alert path, source digest, and the suspect file's hash, device, inode, permission
bits and size. It carries no AI summary or free text, and it is not evidence of a
remediable host.

`persistence.json` supplies independent offline observations of that same file identity for
a disposable-VM scenario after a hypothetical Q2 hold. Its B0 regular-file mode includes
S_IFREG, while the retained case contains permission bits only. The adapter never upgrades
those permission bits or assigns out-of-guest assurance. Test registry, custody, clean
baseline, capacity, hold and clock inputs are explicit test doubles.

The other fixtures cover source-address spray, an HTTP handler audit parent/child chain,
root lab-key suspicion, and a file field contaminated by log instructions. All cases share
one inert case ID. Addresses are documentation-only. No fixture may authorize action or
publication.
