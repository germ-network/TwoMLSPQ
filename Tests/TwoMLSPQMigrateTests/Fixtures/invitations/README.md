Frozen invitation archives written by TwoMLSPQ releases, one directory per release.

- `v0.15.0/` and `v0.16.0/` hold the invitation archives those releases wrote: `anchor-invitation.json`
  (last-resort, unspent), `card-invitation.json` (single-use, unspent), `ids.json` (the client ids the key
  packages were minted for) and `meta.json` (the release version and commit). Each directory comes from one
  mint with fresh keys, and `anchor-invitation.json` and `card-invitation.json` are `{currentPublicKeyPackage,
  persisted}` pairs where `persisted` is the base64 invitation archive.

## v0.21.0

`v0.21.0/` is minted at the v0.21.0 engine (binding contract 36) with the same shapes: `anchor-invitation.json`
(last-resort, unspent), `card-invitation.json` (single-use, unspent) and `card-spent-invitation.json` (the card
after it was spent: its export has no identity). `persisted` is the invitation archive and
`currentPublicKeyPackage` its published `CombinerKeyPackage`. `ids.json` holds the client ids the
key packages were minted for.
