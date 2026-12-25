//! A fixed-size byte-array wrapper for CRH digests.
//!
//! [`ByteDigest<N>`] implements the traits required by the Merkle tree
//! [`Config`](crate::merkle_tree::Config) so that hash functions producing
//! byte arrays (e.g. SHA-256, Blake3) can be used as leaf or inner hashes.

use crate::sponge::Absorb;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

#[cfg(not(feature = "std"))]
use ark_std::vec::Vec;

/// A fixed-size `[u8; N]` wrapper that satisfies all trait bounds required by
/// the Merkle tree digest types (serialization, hashing, absorption, etc.).
#[derive(Clone, Debug, Eq, PartialEq, Hash, CanonicalSerialize, CanonicalDeserialize)]
pub struct ByteDigest<const N: usize>(pub [u8; N]);

impl<const N: usize> Default for ByteDigest<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> AsRef<[u8]> for ByteDigest<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for ByteDigest<N> {
    fn from(value: [u8; N]) -> Self {
        Self(value)
    }
}

impl<const N: usize> Absorb for ByteDigest<N> {
    fn to_sponge_bytes(&self, dest: &mut Vec<u8>) {
        dest.extend_from_slice(&self.0);
    }

    fn to_sponge_field_elements<F: ark_ff::PrimeField>(&self, dest: &mut Vec<F>) {
        dest.push(F::from_be_bytes_mod_order(&self.0));
    }
}
