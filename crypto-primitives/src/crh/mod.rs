//! Collision-resistant hash functions (CRH).
//!
//! A CRH maps arbitrary-length (or fixed-length) inputs to short digests such
//! that it is computationally infeasible to find two distinct inputs with the
//! same digest.
//!
//! # Implementations
//!
//! * [`pedersen`] – Pedersen hash over a prime-order group.
//! * [`bowe_hopwood`] – Bowe–Hopwood variant of Pedersen hashing
//!   (chunk-based, constant-time).
//! * [`poseidon`] – Poseidon algebraic hash (prime-field native).
//! * [`rescue`] – Rescue algebraic hash.
//! * [`sha256`] – SHA-256 wrapper.
//! * [`blake3`] – Blake3 wrapper (requires the `blake3` feature).
//! * [`byte_digest`] – Adapter for any [`digest::Digest`] implementation.
//! * [`injective_map`] – Compose a CRH with an injective map.
//!
//! Enable the `constraints` feature for R1CS gadgets.
#![allow(clippy::upper_case_acronyms)]
use crate::Error;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{borrow::Borrow, fmt::Debug, hash::Hash, rand::Rng};

/// Blake3 hash wrapper (requires the `blake3` feature).
#[cfg(feature = "blake3")]
pub mod blake3;
/// Bowe–Hopwood variant of Pedersen hashing.
pub mod bowe_hopwood;
/// Adapter that wraps any [`digest::Digest`] as a [`CRHScheme`].
pub mod byte_digest;
pub use byte_digest::ByteDigest;
#[cfg(feature = "constraints")]
pub mod constraints;
/// CRH composed with an injective map.
pub mod injective_map;
/// Pedersen hash over a prime-order elliptic-curve group.
pub mod pedersen;
/// Poseidon algebraic hash function.
pub mod poseidon;
/// Rescue algebraic hash function.
pub mod rescue;
/// SHA-256 hash wrapper.
pub mod sha256;
#[cfg(feature = "constraints")]
pub use constraints::*;

/// A collision-resistant hash function (CRH).
///
/// In this release every concrete implementation is fixed-length, but
/// variable-length CRHs may also implement this trait in future versions.
pub trait CRHScheme {
    /// The type of data that can be hashed.
    type Input: ?Sized + Send;
    /// The hash digest.
    type Output: Clone + Eq + Debug + Hash + Default + CanonicalSerialize + CanonicalDeserialize;
    /// Public parameters (e.g. generators for Pedersen).
    type Parameters: Clone + CanonicalSerialize + CanonicalDeserialize + Sync;

    /// Sample public parameters from `r`.
    fn setup<R: Rng>(r: &mut R) -> Result<Self::Parameters, Error>;

    /// Hash `input` under the given `parameters`.
    fn evaluate<T: Borrow<Self::Input>>(
        parameters: &Self::Parameters,
        input: T,
    ) -> Result<Self::Output, Error>;
}

/// A two-to-one CRH used as the inner (non-leaf) hash of a Merkle tree.
///
/// It compresses a pair of digests into one. The Merkle tree first converts
/// leaf digests to bytes before passing them to [`evaluate`](TwoToOneCRHScheme::evaluate).
pub trait TwoToOneCRHScheme {
    /// The input type (typically `[u8]` or a field element).
    type Input: ?Sized;
    /// The output digest type.
    type Output: Clone + Eq + Debug + Hash + Default + CanonicalSerialize + CanonicalDeserialize;
    /// Public parameters.
    type Parameters: Clone + CanonicalSerialize + CanonicalDeserialize + Sync;

    /// Sample public parameters from `r`.
    fn setup<R: Rng>(r: &mut R) -> Result<Self::Parameters, Error>;

    /// Hash a pair of raw inputs (`left_input`, `right_input`).
    fn evaluate<T: Borrow<Self::Input>>(
        parameters: &Self::Parameters,
        left_input: T,
        right_input: T,
    ) -> Result<Self::Output, Error>;

    /// Compress a pair of outputs (same type as `Self::Output`).
    fn compress<T: Borrow<Self::Output>>(
        parameters: &Self::Parameters,
        left_input: T,
        right_input: T,
    ) -> Result<Self::Output, Error>;
}
