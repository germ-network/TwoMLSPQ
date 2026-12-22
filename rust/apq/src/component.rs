//! draft-ietf-mls-combiner-02 component machinery: the `AppDataUpdate` (mls-extensions,
//! 0x0008) epoch-attestation proposal the group rules validate.

use mls_rs::extension::ExtensionType;
use mls_rs::group::proposal::{CustomProposal, ProposalType};

use crate::{CombinerError, Result};

pub(crate) use wire::ApqInfoUpdate;

/// The combiner component id. The draft's id awaits IANA assignment; this is a high,
/// uncommon value. It MUST fit the 16-bit Exporter Tree that `SafeExportSecret` walks:
/// draft-ietf-mls-extensions-08 types `ComponentID` as `uint32` but gives the tree only
/// `2^16` leaves (draft -09 resolves this by narrowing `ComponentID` to `uint16`), and the
/// fork rejects out-of-range ids rather than truncating — so combiner component ids live in
/// `[0, 0x10000)`.
pub(crate) const APQ_COMPONENT_ID: u32 = 0xFF01;

/// The `APQInfo` GroupContext extension type (RFC 9420 private-use extension range).
pub(crate) const APQINFO_EXTENSION_TYPE: ExtensionType = ExtensionType::new(0xF0A1);

/// The `AppBinding` GroupContext extension type (RFC 9420 private-use range, next after
/// [`APQINFO_EXTENSION_TYPE`]).
pub(crate) const APP_BINDING_EXTENSION_TYPE: ExtensionType = ExtensionType::new(0xF0A2);

/// The mls-extensions `AppDataUpdate` proposal type (suggested IANA code point 0x0008).
pub(crate) const APP_DATA_UPDATE: ProposalType = ProposalType::new(0x0008);

/// `AppDataUpdateOperation.update` (mls-extensions §AppDataUpdate).
const APP_DATA_OP_UPDATE: u8 = 1;

// In its own module because the derive-generated impls reference the std `Result`,
// which the crate-local `Result` alias would shadow (same pattern as the session's
// `archive_wire`).
mod wire {

    use mls_rs::mls_rs_codec::{self, MlsDecode, MlsEncode, MlsSize};

    /// The combiner's `AppDataUpdate` payload: the absolute epochs of both halves after a
    /// FULL commit ("the epochs of both groups", -02 §6.1). Receivers verify equality
    /// against the actual post-apply epochs — absolute values, so any number of intervening
    /// PARTIALs or A.5 re-keys reconciles with no extra machinery.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, MlsSize, MlsEncode, MlsDecode)]
    pub(crate) struct ApqInfoUpdate {
        pub(crate) t_epoch: u64,
        pub(crate) pq_epoch: u64,
    }

    /// The mls-extensions `AppDataUpdate` wire shape (op is always `update`; a `remove`
    /// for the combiner component is never legitimate and fails strict decode).
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct AppDataUpdateWire {
        pub(super) component_id: u32,
        pub(super) op: u8,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) update: Vec<u8>,
    }
}

use wire::AppDataUpdateWire;

/// Decode a value and require the input to be fully consumed.
fn decode_all<T: mls_rs::mls_rs_codec::MlsDecode>(mut bytes: &[u8]) -> Result<T> {
    let value = T::mls_decode(&mut bytes).map_err(|_| CombinerError::Mls)?;
    if !bytes.is_empty() {
        return Err(CombinerError::Mls);
    }
    Ok(value)
}

impl ApqInfoUpdate {
    /// Strictly decode an `AppDataUpdate` custom proposal: correct proposal type, the
    /// combiner component, `op = update`, and a fully-consumed payload.
    pub(crate) fn from_custom_proposal(proposal: &CustomProposal) -> Result<Self> {
        if proposal.proposal_type() != APP_DATA_UPDATE {
            return Err(CombinerError::Mls);
        }
        let wire: AppDataUpdateWire = decode_all(proposal.data())?;
        if wire.component_id != APQ_COMPONENT_ID || wire.op != APP_DATA_OP_UPDATE {
            return Err(CombinerError::Mls);
        }
        decode_all(&wire.update)
    }
}
