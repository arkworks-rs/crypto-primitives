//! Commitment schemes.
//!
//! A commitment scheme lets a committer produce a short, binding value (the
//! *commitment*) for an arbitrary message.  The commitment hides the message
//! until the committer chooses to reveal it, and no adversary can open the
//! commitment to a different message (binding).
//!
//! # Implementations
//!
//! * [`pedersen`] – Pedersen commitments over an elliptic-curve group.
//! * [`blake2s`] – Commitments built from the Blake2s hash function.
//! * [`injective_map`] – A generic wrapper that post-composes a Pedersen
//!   commitment with an injective map (e.g. to compress the output).
//!
//! Enable the `constraints` feature for R1CS gadgets.

use crate::Error;
use ark_ff::UniformRand;
use ark_serialize::CanonicalSerialize;
use ark_std::{fmt::Debug, hash::Hash, rand::Rng};

/// Blake2s-based commitment scheme.
pub mod blake2s;
/// Commitment composed with an injective map.
pub mod injective_map;
/// Pedersen commitment over an elliptic-curve group.
pub mod pedersen;

#[cfg(feature = "constraints")]
pub mod constraints;
#[cfg(feature = "constraints")]
pub use constraints::*;

/// A generic commitment scheme.
///
/// Implementors bind a byte-string message together with randomness to produce
/// a commitment output.
pub trait CommitmentScheme {
    /// The commitment value.
    type Output: CanonicalSerialize + Clone + Default + Eq + Hash + Debug;
    /// Public parameters needed to compute commitments.
    type Parameters: Clone;
    /// The type of randomness used for hiding.
    type Randomness: CanonicalSerialize + Clone + Default + Eq + UniformRand + Debug;

    /// Sample public parameters from `r`.
    fn setup<R: Rng>(r: &mut R) -> Result<Self::Parameters, Error>;

    /// Commit to `input` using public `parameters` and randomness `r`.
    fn commit(
        parameters: &Self::Parameters,
        input: &[u8],
        r: &Self::Randomness,
    ) -> Result<Self::Output, Error>;
}
