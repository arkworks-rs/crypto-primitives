//! Pseudorandom functions (PRF).
//!
//! A PRF is a keyed function that is indistinguishable from a truly random
//! function to any efficient adversary who does not know the seed.
//!
//! # Implementations
//!
//! * [`blake2s`] – PRF built from the Blake2s hash function.
//!
//! Enable the `constraints` feature for R1CS gadgets.
#![allow(clippy::upper_case_acronyms)]
use crate::Error;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{fmt::Debug, hash::Hash};

#[cfg(feature = "constraints")]
pub mod constraints;
#[cfg(feature = "constraints")]
pub use constraints::*;

/// Blake2s-based pseudorandom function.
pub mod blake2s;
pub use self::blake2s::*;

/// A pseudorandom function (PRF).
///
/// Given a secret `Seed` and an `Input`, the PRF produces an `Output` that is
/// computationally indistinguishable from random to anyone without the seed.
pub trait PRF {
    /// The PRF input type.
    type Input: CanonicalDeserialize + Default;
    /// The PRF output type.
    type Output: CanonicalSerialize + Eq + Clone + Debug + Default + Hash;
    /// The secret seed (key) type.
    type Seed: CanonicalDeserialize + CanonicalSerialize + Clone + Default + Debug;

    /// Evaluate the PRF on `input` using the given `seed`.
    fn evaluate(seed: &Self::Seed, input: &Self::Input) -> Result<Self::Output, Error>;
}
