//! Rows from the frozen corpus in `Tests/TwoMLSPQMigrateTests/Fixtures` (its README says
//! how they were written), for tests that restore a stored row and mutate its bytes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;

use crate::{Archive, Result, TwoMlsPqSession};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Tests/TwoMLSPQMigrateTests/Fixtures")
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

/// A session's two stored slots.
#[derive(Clone)]
pub(crate) struct Row {
    pub core: Option<Vec<u8>>,
    pub checkpoint: Vec<u8>,
}

impl Row {
    fn from_json(path: &Path) -> Self {
        let row = json(path);
        Row {
            core: row.get("core").filter(|v| !v.is_null()).map(bytes),
            checkpoint: bytes(&row["checkpoint"]),
        }
    }

    pub fn restore(&self) -> Result<Arc<TwoMlsPqSession>> {
        TwoMlsPqSession::restore(
            self.core.clone().map(|bytes| Archive { bytes }),
            Some(Archive {
                bytes: self.checkpoint.clone(),
            }),
        )
    }

    /// Restores the checkpoint alone (it is a complete state), with `edit` applied to it.
    pub fn restore_checkpoint_edited(
        &self,
        edit: impl FnOnce(&mut Vec<u8>),
    ) -> Result<Arc<TwoMlsPqSession>> {
        let mut checkpoint = self.checkpoint.clone();
        edit(&mut checkpoint);
        TwoMlsPqSession::restore(None, Some(Archive { bytes: checkpoint }))
    }
}

/// A `PQSession.Persisted` row of one release's point (`p3-steady`, …).
pub(crate) fn point(release: &str, point: &str, side: &str) -> Row {
    Row::from_json(
        &root()
            .join(release)
            .join(point)
            .join(format!("{side}.json")),
    )
}

/// A party's row from a v0.21.0 scenario capture.
#[cfg(feature = "cryptokit")]
pub(crate) fn scenario(path: &str, name: &str) -> Row {
    Row::from_json(
        &root()
            .join("v0.21.0")
            .join(path)
            .join(format!("{name}.json")),
    )
}

/// A row the migration unit tests used to build live (`established-initiator`, …).
pub(crate) fn rust_migration(state: &str) -> Row {
    let directory = root().join("v0.21.0/rust-migration").join(state);
    Row {
        core: Some(std::fs::read(directory.join("core.bin")).unwrap()),
        checkpoint: std::fs::read(directory.join("checkpoint.bin")).unwrap(),
    }
}

/// `fresh`: a session's matching core and checkpoint. `stale`: the same core with a
/// checkpoint from before a PQ round.
pub(crate) fn stale_checkpoint(which: &str) -> Row {
    Row::from_json(
        &root()
            .join("v0.21.0/stale-checkpoint")
            .join(format!("{which}.json")),
    )
}

/// An invitation row a release wrote (`anchor`, `card`, `card-spent`).
fn invitation_row(release: &str, name: &str) -> Value {
    json(
        &root()
            .join("invitations")
            .join(release)
            .join(format!("{name}-invitation.json")),
    )
}

/// The archive bytes of that invitation.
pub(crate) fn invitation(release: &str, name: &str) -> Vec<u8> {
    bytes(&invitation_row(release, name)["persisted"])
}

/// The `CombinerKeyPackage` encoding that invitation published.
pub(crate) fn published_key_package(release: &str, name: &str) -> Vec<u8> {
    bytes(&invitation_row(release, name)["currentPublicKeyPackage"])
}
