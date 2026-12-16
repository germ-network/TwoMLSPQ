---
"@germ-network/two-mls-pq": minor
---

Remove the `ArchiveSink` foreign callback so Rust never calls a host function pointer. Sessions and invitations now queue their persistence blobs (`enable_persistence` + `take_persisted`), and the Swift wrapper drains them into the installed `PersistenceSink` before each mutating call returns — same blobs, same order, same timing; the wrapper's public API is unchanged. Also drops FFI exports with no Swift caller (`version`, `pq_frame_kind`, `accept`, `has_receive_group`, `processed_welcome_group_id`, `generate_combiner_key_package`, and `MlsCipherSuite`'s `ml_kem_768`/`x25519_aes128`/`is_combiner_pq`/`is_combiner_classical`). Binding contract 37.
