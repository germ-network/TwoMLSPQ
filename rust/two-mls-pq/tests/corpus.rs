//! The archive readers against the frozen corpus in `Tests/TwoMLSPQMigrateTests/Fixtures`:
//! every row any shipped release wrote must still restore, and (under CryptoKit, whose
//! key-length guards the export needs) export.

use std::error::Error;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mls_rs::mls_rs_codec::MlsDecode;
use mls_rs::{KeyPackage, MlsMessage};
use serde_json::Value;
use two_mls_pq::key_packages::{decode_combiner_key_package, TwoMlsPqInvitation};
use two_mls_pq::{binding_contract_version, version, Archive, TwoMlsPqSession};

type Res<T = ()> = Result<T, Box<dyn Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Tests/TwoMLSPQMigrateTests/Fixtures")
}

fn json(path: &Path) -> Res<Value> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn field<'a>(value: &'a Value, key: &str) -> Res<&'a Value> {
    value.get(key).ok_or_else(|| format!("no `{key}`").into())
}

fn bytes(value: &Value) -> Res<Vec<u8>> {
    let text = value.as_str().ok_or("not a string")?;
    Ok(STANDARD.decode(text)?)
}

struct SessionRow {
    label: String,
    core: Option<Vec<u8>>,
    checkpoint: Vec<u8>,
    /// What the writing release reported as `sendGroupId`, where it recorded one.
    send_group_id: Option<Vec<u8>>,
    /// False for a row that is meant to fail `migration_export`.
    #[cfg_attr(not(feature = "cryptokit"), allow(dead_code))]
    exports: bool,
}

impl SessionRow {
    fn restore(&self) -> two_mls_pq::Result<std::sync::Arc<TwoMlsPqSession>> {
        TwoMlsPqSession::restore(
            self.core.clone().map(|bytes| Archive { bytes }),
            Some(Archive {
                bytes: self.checkpoint.clone(),
            }),
        )
    }
}

fn session_row(path: &Path, label: String, send_group_id: Option<Vec<u8>>) -> Res<SessionRow> {
    let row = json(path)?;
    let core = match row.get("core") {
        None | Some(Value::Null) => None,
        Some(core) => Some(bytes(core)?),
    };
    Ok(SessionRow {
        label,
        core,
        checkpoint: bytes(field(&row, "checkpoint")?)?,
        send_group_id,
        exports: true,
    })
}

fn index() -> Res<Value> {
    json(&fixtures().join("v0.21.0/INDEX.json"))
}

fn strings(value: &Value) -> Res<Vec<String>> {
    value
        .as_array()
        .ok_or("not an array")?
        .iter()
        .map(|item| Ok(item.as_str().ok_or("not a string")?.to_owned()))
        .collect()
}

fn session_rows() -> Res<Vec<SessionRow>> {
    let root = fixtures();
    let index = index()?;
    let points_meta = json(&root.join("v0.21.0/meta.json"))?;
    let mut rows = Vec::new();
    for version in ["v0.15.0", "v0.16.0", "v0.21.0"] {
        let mut points = if version == "v0.21.0" {
            strings(field(&index, "points")?)?
        } else {
            let mut names = Vec::new();
            for entry in std::fs::read_dir(root.join(version))? {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if name.starts_with('p') {
                    names.push(name);
                }
            }
            names
        };
        points.sort();
        for point in points {
            for side in ["initiator", "acceptor"] {
                let recorded = if version == "v0.21.0" {
                    Some(bytes(field(
                        field(field(field(&points_meta, "points")?, &point)?, side)?,
                        "sendGroupId",
                    )?)?)
                } else {
                    None
                };
                rows.push(session_row(
                    &root.join(version).join(&point).join(format!("{side}.json")),
                    format!("{version}/{point}/{side}"),
                    recorded,
                )?);
            }
        }
    }
    for scenario in field(&index, "scenarios")?
        .as_array()
        .ok_or("scenarios is not an array")?
    {
        let path = field(scenario, "path")?.as_str().ok_or("path")?;
        let directory = root.join("v0.21.0").join(path);
        let meta = json(&directory.join("meta.json"))?;
        let mut names: Vec<_> = field(scenario, "rows")?
            .as_object()
            .ok_or("rows is not an object")?
            .iter()
            .filter(|(_, kind)| kind.as_str() == Some("session"))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        for name in names {
            rows.push(session_row(
                &directory.join(format!("{name}.json")),
                format!("v0.21.0/{path}/{name}"),
                Some(bytes(field(field(&meta, "sendGroupId")?, &name)?)?),
            )?);
        }
    }
    for state in strings(field(&index, "rustMigration")?)? {
        let directory = root.join("v0.21.0/rust-migration").join(&state);
        rows.push(SessionRow {
            label: format!("v0.21.0/rust-migration/{state}"),
            core: Some(std::fs::read(directory.join("core.bin"))?),
            checkpoint: std::fs::read(directory.join("checkpoint.bin"))?,
            send_group_id: None,
            exports: state != "initial-return-kp-impossible",
        });
    }
    let stale = field(&index, "stale")?.as_str().ok_or("stale")?;
    rows.push(session_row(
        &root.join("v0.21.0").join(stale).join("fresh.json"),
        format!("v0.21.0/{stale}/fresh"),
        None,
    )?);
    Ok(rows)
}

struct InvitationRow {
    label: String,
    archive: Vec<u8>,
}

fn invitation_rows() -> Res<Vec<InvitationRow>> {
    let root = fixtures();
    let index = index()?;
    let mut rows = Vec::new();
    let mut releases: Vec<_> = field(&index, "invitations")?
        .as_object()
        .ok_or("invitations is not an object")?
        .iter()
        .collect();
    releases.sort_by_key(|(release, _)| release.as_str());
    for (release, names) in releases {
        for name in strings(names)? {
            let stored = json(&root.join("invitations").join(release).join(&name))?;
            rows.push(InvitationRow {
                label: format!("{release}/{name}"),
                archive: bytes(field(&stored, "persisted")?)?,
            });
        }
    }
    for scenario in field(&index, "scenarios")?
        .as_array()
        .ok_or("scenarios is not an array")?
    {
        let path = field(scenario, "path")?.as_str().ok_or("path")?;
        let mut names: Vec<_> = field(scenario, "rows")?
            .as_object()
            .ok_or("rows is not an object")?
            .iter()
            .filter(|(_, kind)| kind.as_str() == Some("invitation"))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        for name in names {
            let row = json(&root.join("v0.21.0").join(path).join(format!("{name}.json")))?;
            rows.push(InvitationRow {
                label: format!("{path}/{name}"),
                archive: bytes(field(&row, "bytes")?)?,
            });
        }
    }
    Ok(rows)
}

#[test]
fn every_session_row_restores() -> Res {
    let rows = session_rows()?;
    assert!(rows.len() > 200, "{} rows", rows.len());
    for row in &rows {
        row.restore()
            .map_err(|error| format!("{}: {error:?}", row.label))?;
    }
    Ok(())
}

#[cfg(feature = "cryptokit")]
#[test]
fn every_session_row_exports() -> Res {
    let mut refused = 0;
    let mut ledger_entries = 0;
    for row in session_rows()? {
        let export = row.restore()?.migration_export();
        if row.exports {
            let export = export.map_err(|error| format!("{}: {error:?}", row.label))?;
            for entry in &export.send_cross_psk_ledger {
                assert!(
                    !entry.psk_id.is_empty() && !entry.psk.is_empty(),
                    "{}: ledger entry at epoch {} lost its id or value",
                    row.label,
                    entry.epoch
                );
                ledger_entries += 1;
            }
        } else {
            assert!(
                matches!(
                    export.as_ref().err(),
                    Some(two_mls_pq::TwoMlsPqError::ArchiveInvalid)
                ),
                "{}: expected ArchiveInvalid, got {:?}",
                row.label,
                export.as_ref().err()
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 1);
    assert!(ledger_entries > 0, "no row carries a PSK ledger entry");
    Ok(())
}

#[test]
fn every_invitation_restores() -> Res {
    let rows = invitation_rows()?;
    assert!(rows.len() > 8, "{} rows", rows.len());
    for row in &rows {
        TwoMlsPqInvitation::restore(row.archive.clone())
            .map_err(|error| format!("{}: {error:?}", row.label))?;
    }
    Ok(())
}

#[cfg(feature = "cryptokit")]
#[test]
fn every_invitation_exports() -> Res {
    for row in invitation_rows()? {
        TwoMlsPqInvitation::restore(row.archive.clone())?
            .migration_export()
            .map_err(|error| format!("{}: {error:?}", row.label))?;
    }
    Ok(())
}

/// Consumers key stored rows by this id, so it must match what the writing release
/// reported. Only v0.21.0 captures record it.
#[test]
fn send_group_id_matches_captured_id() -> Res {
    let mut checked = 0;
    for row in session_rows()? {
        let Some(recorded) = &row.send_group_id else {
            continue;
        };
        let id = row.restore()?.send_group_id().ok_or("no send group")?;
        assert_eq!(&id.classical.bytes, recorded, "{}", row.label);
        checked += 1;
    }
    assert!(checked > 200, "{checked} ids checked");
    Ok(())
}

/// The credential identifier of a bare or `MLSMessage`-framed key package.
fn leaf_client_id(key_package: &[u8]) -> Res<Vec<u8>> {
    let key_package = match MlsMessage::from_bytes(key_package) {
        Ok(message) => message.into_key_package().ok_or("not a key package")?,
        Err(_) => KeyPackage::mls_decode(&mut &*key_package)?,
    };
    let credential = &key_package.signing_identity().credential;
    Ok(credential
        .as_basic()
        .ok_or("not a basic credential")?
        .identifier
        .clone())
}

#[test]
fn decode_combiner_key_package_reads_frozen_invitation_kp() -> Res {
    let root = fixtures().join("invitations/v0.16.0");
    let stored = json(&root.join("anchor-invitation.json"))?;
    let ids = json(&root.join("ids.json"))?;
    let anchor = bytes(field(
        &ids,
        "anchorClientId_helloAgentKeyWireFormat_base64",
    )?)?;

    let decoded = decode_combiner_key_package(bytes(field(&stored, "currentPublicKeyPackage")?)?)?;
    assert_eq!(leaf_client_id(&decoded.classical)?, anchor);
    assert_eq!(leaf_client_id(&decoded.pq)?, anchor);
    Ok(())
}

#[test]
fn version_and_contract_are_reported() {
    assert!(!version().is_empty());
    assert_eq!(binding_contract_version(), 37);
}
