//! Re-exports of the [`ark-snark`](https://docs.rs/ark-snark) SNARK traits.
//!
//! This module re-exports the `SNARK` trait and related types from `ark-snark`
//! for convenience. Enable the `constraints` feature for the R1CS verifier
//! gadget ([`constraints::SNARKGadget`]).

#[cfg(feature = "constraints")]
pub mod constraints;
#[cfg(feature = "constraints")]
pub use constraints::*;

pub use ark_snark::*;
