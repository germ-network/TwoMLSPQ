//! The `{classical, pq}` group pair as a stored session holds it: loading a stored pair and
//! reading a member's identity.

use mls_rs::{
    client_builder::MlsConfig, psk::PreSharedKey, CryptoProvider, Group, KeyPackageStorage,
};
use zeroize::Zeroizing;

use crate::client::{CombinerClient, OurConfig, PqConfig};
use crate::{CombinerError, Result};

/// APQ welcome envelope tag: `[0x01][u32-LE classical-len][classical][u32-LE pq-len][pq]`.
pub const APQ_TAG: u8 = 0x01;

/// APQ private-message envelope tag:
/// `[0x05][u32-LE t-len][t_message][u32-LE pq-len][pq_message]`.
///
/// Germ framing around draft-ietf-mls-combiner-02 §7's `APQPrivateMessage`:
///
/// ```text
/// struct {
///   MLSPrivateMessage t_message;
///   MLSPrivateMessage pq_message;
/// } APQPrivateMessage
/// ```
///
/// The draft defines no `APQCommit` — a FULL commit travels as this, each half's message
/// carrying its own session's commit. That is what this is for: the A.3/A.4 bind's two
/// commits, ridden as the message frame's staple.
///
/// **Why the tag exists.** The struct cannot self-discriminate: its first byte is its inner
/// `MLSPrivateMessage`'s, i.e. `0x00`, which is exactly a bare `MLSMessage`. The staple slot
/// tells its forms apart by first byte alone (`0x00` MLSMessage vs `0x01` APQWelcome), so
/// the draft shape is wrapped, as [`APQ_TAG`] wraps `APQWelcome`.
pub const APQ_PRIVATE_MESSAGE_TAG: u8 = 0x05;

pub(crate) type MlsGroup<S, C> = Group<OurConfig<S, C>>;
pub type PqMlsGroup<S, P> = Group<PqConfig<S, P>>;

pub struct CombinerGroup<S, C, P>
where
    S: KeyPackageStorage + Clone,
    C: CryptoProvider + Clone,
    P: CryptoProvider + Clone,
{
    pub classical: MlsGroup<S, C>,
    /// `None` while the PQ half is deferred: an acceptor's send group before the A.3
    /// bootstrap, and the initiator's recv group mirroring it.
    pub pq: Option<PqMlsGroup<S, P>>,
}

/// One Combiner group's stored state: a per-group blob per half, consumed by
/// [`load_combiner_group`]. The blobs are plaintext secret material (see
/// `storage::PersistableGroupStorage`).
pub struct CombinerGroupState {
    pub classical: Zeroizing<Vec<u8>>,
    pub pq: Option<Zeroizing<Vec<u8>>>,
}

/// Rebuild a [`CombinerGroup`] on `client` from exported state: import each half's record
/// into the client's storage, then load the group from it. The loaded groups write through
/// `client`'s storage from here on.
pub fn load_combiner_group<S, C, P>(
    client: &CombinerClient<S, C, P>,
    state: &CombinerGroupState,
) -> Result<CombinerGroup<S, C, P>>
where
    S: KeyPackageStorage + Clone,
    C: CryptoProvider + Clone,
    P: CryptoProvider + Clone,
{
    let classical_id = client
        .classical_group_storage()
        .import_group(&state.classical)?;
    let classical = client
        .classical()
        .load_group(&classical_id)
        .map_err(|_| CombinerError::Mls)?;
    let pq = match &state.pq {
        Some(bytes) => {
            let pq_id = client.pq_group_storage().import_group(bytes)?;
            Some(
                client
                    .pq()
                    .load_group(&pq_id)
                    .map_err(|_| CombinerError::Mls)?,
            )
        }
        None => None,
    };
    Ok(CombinerGroup { classical, pq })
}

/// A draft-02 `application` PSK derived from a group's exporter tree: the component id and
/// `psk_id` that name it in a commit, and the value itself.
#[derive(Clone)]
pub struct ExportedPsk {
    component_id: u32,
    psk_id: Vec<u8>,
    psk: PreSharedKey,
}

impl ExportedPsk {
    /// The component id naming this application PSK in a commit.
    pub fn component_id(&self) -> u32 {
        self.component_id
    }
    /// The opaque `psk_id` naming this application PSK in a commit.
    pub fn psk_id(&self) -> &[u8] {
        &self.psk_id
    }
    /// The PSK value.
    pub fn psk(&self) -> &PreSharedKey {
        &self.psk
    }

    /// Reconstruct an `ExportedPsk` from its archived parts. The value is not re-derived from any group (the exporter leaf is long consumed);
    /// this is how a restored session recovers a ledgered cross-party PSK.
    pub fn from_parts(component_id: u32, psk_id: Vec<u8>, psk: PreSharedKey) -> Self {
        Self {
            component_id,
            psk_id,
            psk,
        }
    }
}

/// Extract the ClientId bytes of the member at `leaf_index` in `group` (Basic credential).
pub fn sender_client_id<Cfg: MlsConfig>(group: &Group<Cfg>, leaf_index: u32) -> Result<Vec<u8>> {
    let member = group
        .roster()
        .member_with_index(leaf_index)
        .map_err(|_| CombinerError::DecryptionFailed)?;
    let basic = member
        .signing_identity
        .credential
        .as_basic()
        .ok_or(CombinerError::DecryptionFailed)?;
    Ok(basic.identifier.clone())
}

#[cfg(test)]
mod tests {

    // apq's tests exercise the generic combiner with mls-rs's default in-memory store and
    // aws-lc backing both halves (portable: identical on Linux and macOS); the capture/serve
    // store used for real invitations lives in the `two-mls-pq` crate.
}
