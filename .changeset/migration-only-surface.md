---
"@germ-network/two-mls-pq": minor
---

Cut the package to the migration surface: the archive readers (`TwoMlsPqSession.restore`, `TwoMlsPqInvitation.restore`), `migrationExport`, `decode_combiner_key_package`, `version` and `binding_contract_version`. Every live session and invitation operation is removed. Binding contract 37.
