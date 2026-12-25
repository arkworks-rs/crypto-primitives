//! A library of useful cryptographic primitives built on top of the
//! [arkworks](https://arkworks.rs) ecosystem.
//!
//! This crate provides trait definitions and concrete implementations for
//! common cryptographic building blocks used in zero-knowledge proof systems
//! and other privacy-preserving protocols.
//!
//! # Available primitives
//!
//! Each primitive is behind a feature flag of the same name:
//!
//! | Feature | Module | Description |
//! |---------|--------|-------------|
//! | `commitment` | [`commitment`] | Commitment schemes (Pedersen, Blake2s, injective-map) |
//! | `crh` | [`crh`] | Collision-resistant hash functions (Pedersen, Bowe–Hopwood, Poseidon, SHA-256, etc.) |
//! | `merkle_tree` | [`merkle_tree`] | Merkle tree with configurable leaf/inner hashes and multi-proof support |
//! | `encryption` | [`encryption`] | Asymmetric encryption (ElGamal) |
//! | `prf` | [`prf`] | Pseudorandom functions (Blake2s) |
//! | `signature` | [`signature`] | Signature schemes (Schnorr) |
//! | `snark` | [`snark`] | Re-exports of the [`ark-snark`](https://docs.rs/ark-snark) SNARK trait |
//! | `sponge` | [`sponge`] | Cryptographic sponge constructions (Poseidon, Rescue, Merlin) |
//!
//! Enable the `constraints` feature to get R1CS gadgets for each primitive
//! (requires [`ark-r1cs-std`](https://docs.rs/ark-r1cs-std)).
//!
//! # Example
//!
//! ```ignore
//! use ark_crypto_primitives::crh::{CRHScheme, sha256::Sha256};
//! use ark_std::test_rng;
//!
//! let rng = &mut test_rng();
//! let params = Sha256::setup(rng).unwrap();
//! let hash = Sha256::evaluate(&params, b"hello world").unwrap();
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(
    unused,
    future_incompatible,
    nonstandard_style,
    rust_2018_idioms,
    // missing_docs
)]
#![forbid(unsafe_code)]

#[macro_use]
extern crate ark_std;

#[macro_use]
extern crate educe;

#[allow(unused_imports)]
pub(crate) use ark_std::{borrow::ToOwned, boxed::Box, vec::Vec};
mod macros;

/// Commitment schemes: bind a message with hiding randomness so it can be
/// revealed later.
#[cfg(feature = "commitment")]
pub mod commitment;

/// Collision-resistant hash functions (CRH).
#[cfg(feature = "crh")]
pub mod crh;

/// Merkle tree built from a configurable leaf hash and two-to-one inner hash.
#[cfg(feature = "merkle_tree")]
pub mod merkle_tree;

/// Asymmetric (public-key) encryption schemes.
#[cfg(feature = "encryption")]
pub mod encryption;

/// Pseudorandom functions (PRF).
#[cfg(feature = "prf")]
pub mod prf;

/// Digital signature schemes.
#[cfg(feature = "signature")]
pub mod signature;

/// Re-exports of the [`ark-snark`](https://docs.rs/ark-snark) SNARK traits.
#[cfg(feature = "snark")]
pub mod snark;

/// Cryptographic sponge constructions (Poseidon, Rescue, Merlin).
#[cfg(feature = "sponge")]
pub mod sponge;

/// Errors returned by primitives in this crate.
#[derive(Debug)]
pub enum Error {
    /// The input byte slice has an incorrect length for the primitive.
    IncorrectInputLength(usize),
    /// A group element is not in the prime-order subgroup.
    NotPrimeOrder,
    /// A wrapped error from an underlying operation.
    GenericError(Box<dyn ark_std::error::Error + Send>),
    /// A serialization/deserialization error from [`ark-serialize`](https://docs.rs/ark-serialize).
    SerializationError(ark_serialize::SerializationError),
}

impl ark_std::fmt::Display for Error {
    fn fmt(&self, f: &mut ark_std::fmt::Formatter<'_>) -> ark_std::fmt::Result {
        match self {
            Self::IncorrectInputLength(len) => write!(f, "incorrect input length: {len}"),
            Self::NotPrimeOrder => write!(f, "element is not prime order"),
            Self::GenericError(e) => write!(f, "{e}"),
            Self::SerializationError(e) => write!(f, "{e}"),
        }
    }
}

impl ark_std::error::Error for Error {}

impl From<ark_serialize::SerializationError> for Error {
    fn from(e: ark_serialize::SerializationError) -> Self {
        Self::SerializationError(e)
    }
}
