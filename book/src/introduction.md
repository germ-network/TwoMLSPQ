# Introduction

TwoMLSPQ is the Rust + UniFFI core, and the Swift wrapper around it, that **reads the stored
state of the Rust TwoMLSPQ engine and hands it to the native Swift engine**. It no longer runs
live sessions: it restores a stored session or invitation row and exports its complete state for
`TwoMLSPQMigrate` to mint into the native engine.

The engine that wrote those rows was a 1:1 post-quantum end-to-end encrypted messaging protocol on
top of **two send groups**, one per party. Each send group is an **APQ group** — a classical MLS
group and a PQ MLS group bound by a PSK chain, following `draft-ietf-mls-combiner-02` and
instantiated with ML-KEM-768 (FIPS 203). A stored row can be at any point of that protocol, so the
reader has to understand all of it.

## What this package does

```
stored row ──restore──▶ TwoMlsPqSession / TwoMlsPqInvitation ──migrationExport──▶ SessionMigrationExport / MigrationExport
                          (Rust, read-only)                                          │
                                                                                   TwoMLSPQMigrate mints the native state
```

- **Restore** — `TwoMlsPqSession.restore(core:checkpoint:)` and `TwoMlsPqInvitation.restore(archive:)`
  rebuild a row, and fail closed on a malformed, torn or foreign one.
- **Export** — `migrationExport()` returns everything the native engine needs, including the
  state a row holds in the middle of a PQ round or a rotation.
- **Nothing else** — no establishment, sending, receiving, rotation or persistence. The exported
  FFI is the small allowlist in the [API Reference](./api-reference.md).

The Swift package has two library modules (plus the binding-free `TwoMLSPQTypes` that `TwoMLSPQ` re-exports). `TwoMLSPQ` wraps the readers (`PQSession`,
`PQInvitation`) and maps backend errors to `SessionError`. `TwoMLSPQMigrate` mints the native
engine's state from an export; it depends on twomlspq-swift, swift-mls and swift-secret-bytes.

## About the other chapters

The remaining chapters describe the protocol that produced the rows, as it was deployed:
cipher suites, the session lifecycle, wire format, header encryption, protocol flows and PSK
binding. They are the reference for what a stored row means. They describe the live engine,
which this package no longer contains: where a chapter names an operation such as
`prepare_to_encrypt` or `process_incoming`, that operation is not part of this package's API.
