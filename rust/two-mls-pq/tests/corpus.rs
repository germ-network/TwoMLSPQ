//! The archive readers against the frozen corpus in `Tests/TwoMLSPQMigrateTests/Fixtures`:
//! every row any shipped release wrote must still restore, and (under CryptoKit, whose
//! key-length guards the export needs) export.

#[test]
#[ignore = "not yet implemented"]
fn every_session_row_restores() {}

#[cfg(feature = "cryptokit")]
#[test]
#[ignore = "not yet implemented"]
fn every_session_row_exports() {}

#[test]
#[ignore = "not yet implemented"]
fn every_invitation_restores() {}

#[cfg(feature = "cryptokit")]
#[test]
#[ignore = "not yet implemented"]
fn every_invitation_exports() {}

/// Consumers key stored rows by this id, so it must match what the writing release
/// reported. Only v0.21.0 captures record it.
#[test]
#[ignore = "not yet implemented"]
fn send_group_id_matches_captured_id() {}

#[test]
#[ignore = "not yet implemented"]
fn decode_combiner_key_package_reads_frozen_invitation_kp() {}

#[test]
#[ignore = "not yet implemented"]
fn version_and_contract_are_reported() {}
