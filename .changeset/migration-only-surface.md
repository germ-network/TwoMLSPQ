---
"@germ-network/two-mls-pq": minor
---

Cut the package to the migration surface. The exported API is the archive readers (`TwoMlsPqSession.restore`, `TwoMlsPqInvitation.restore`), `migrationExport`, `sendGroupId`, `decode_combiner_key_package`, `version` and `binding_contract_version`. Every live session and invitation operation is removed, with the Rust that only they reached, `PQDigest`, the cross-engine tests and the benchmarks. The readers are tested against a frozen corpus of stored rows. Binding contract 37.
