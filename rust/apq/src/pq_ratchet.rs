//! The initiator-side ephemeral of a Germ PQ ratchet round (two-mls-pq book: Protocol Flows
//! §A.4), as a stored session archive holds it.

use mls_rs::crypto::{HpkePublicKey, HpkeSecretKey};
use zeroize::Zeroizing;

/// Initiator-side ephemeral for one PQ ratchet round. Holds the decapsulation key; the
/// encapsulation key is what goes on the wire. Dropped (zeroizing the DK) once the round binds.
pub struct PqEphemeral {
    dk: HpkeSecretKey,
    ek: HpkePublicKey,
}

impl PqEphemeral {
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.ek.as_ref().to_vec()
    }

    /// The decapsulation (secret) key bytes, kept `Zeroizing`. The one piece of held
    /// state an initiator-side mid-round session archive persists; pairs with
    /// [`encapsulation_key`](Self::encapsulation_key) and [`from_bytes`](Self::from_bytes).
    pub fn decapsulation_key(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.dk.as_ref().to_vec())
    }

    /// Rebuild an ephemeral from its serialised decapsulation and encapsulation key
    /// bytes (an initiator-side mid-A.4 archive restore). The bytes are wrapped, not
    /// validated.
    pub fn from_bytes(dk: &[u8], ek: &[u8]) -> Self {
        Self {
            dk: HpkeSecretKey::from(dk.to_vec()),
            ek: HpkePublicKey::from(ek.to_vec()),
        }
    }
}
