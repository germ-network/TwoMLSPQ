# API Reference

The exported surface is an allowlist: `scripts/check-ffi-surface.sh` diffs the generated
binding's FFI symbols, its public types, and every `public` declaration of the `TwoMLSPQ`
wrapper against `scripts/ffi-surface.txt`, and fails on anything added or left over. The
authoritative detail is rustdoc (`cargo doc -p two-mls-pq --open`). Exported names are flat
because UniFFI has no module paths (`Combiner*` is the code-name prefix for the APQ pieces,
e.g. `CombinerKeyPackage`, an APQ group's paired key packages).

## Rust / UniFFI

| Export | Purpose |
|---|---|
| `TwoMlsPqSession.restore(core, checkpoint)` | Rebuild a stored session row from its two slots. The PQ trees come from the checkpoint, the rest from whichever slot has the higher sequence number. |
| `TwoMlsPqSession.migration_export()` | The row's complete state for the native engine. CryptoKit builds only. |
| `TwoMlsPqSession.send_group_id()` | The id the row is keyed by. |
| `TwoMlsPqInvitation.restore(archive)` | Rebuild a stored invitation row. |
| `TwoMlsPqInvitation.migration_export()` | The invitation's identity, key packages and their private material. |
| `decode_combiner_key_package(bytes)` | Decode a stored `CombinerKeyPackage` blob. |
| `version()` | The crate version. |
| `binding_contract_version()` | The binding canary, below. |
| `MlsCipherSuite.value()` | The suite's wire value. |

The records these return (`SessionMigrationExport`, `MigrationExport` and their parts) are plain
data with no behaviour, and they hold plaintext secret material: seal them, and never persist them
unsealed.

## Binding contract

`binding_contract_version() -> u64` is a canary the Swift layer asserts at first use. UniFFI's own
load-time checksums cover function signatures only. This value is bumped on any shape change to an
exported record or the error enum, so a stale binding/binary pairing fails with an actionable
message instead of mis-reading an export buffer.

## Swift wrapper (`TwoMLSPQ`)

| Declaration | Purpose |
|---|---|
| `PQSession.Persisted` | The two stored slots of a session row (`core`, `checkpoint`), built with `init(core:checkpoint:)`. |
| `PQSession.init(persisted:)` | Restore a row. |
| `PQSession.localSessionId` | The id a row is keyed by. |
| `PQSession.migrationExport()` | Export a restored session. |
| `PQInvitationArchive` | The bytes a stored invitation row holds, built with `init(bytes:)`. `PQInvitation.Persisted` is its typealias. |
| `PQInvitation.init(persisted:)` | Restore an invitation row. |
| `PQInvitation.migrationExport()` | Export a restored invitation. |

Both readers throw `SessionError`. The exports feed `SessionMigrator.mint` and
`InvitationMigrator.mintArchive` in `TwoMLSPQMigrate`.

## Errors

The binding keeps the full flat `TwoMlsPqError` enum, because removing a case is a binding-contract
change. mls-rs error types never cross the FFI boundary. The wrapper translates every case to
`SessionError`, depending on which entry point threw:

- `ArchiveInvalid` → `.archiveInvalid`. The row or its slots are malformed, torn or foreign.
  Discard the artifact.
- `Mls` at **restore** → `.internalError`: state that cannot be decoded.
- `Mls` at **export** → `.checkpointPending`: the export hit a torn in-memory state. Reload the row
  from storage and export again. Retryable.
- `SessionNotReady` → `.sequenceViolation`.
- `UnsupportedCipherSuite`, `CipherSuiteMismatch`, `InvalidKeyPackage` and the rest map to the
  `SessionError` code of the same name, except `PskBinding` → `.internalError`, `PqNotAvailable` →
  `.pqUnavailable` and `RemoteIdentityMismatch` → `.identityMismatch`. The mapping is exhaustive (no `default`), so adding a case
  to the binding fails compilation in `SessionErrorBridge.swift`.

`ErrorContractTests` pins the restore and export mappings.
