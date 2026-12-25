//! Asymmetric (public-key) encryption schemes.
//!
//! An asymmetric encryption scheme allows anyone with the public key to encrypt
//! a plaintext, while only the holder of the corresponding secret key can
//! decrypt the resulting ciphertext.
//!
//! # Implementations
//!
//! * [`elgamal`] – ElGamal encryption over a prime-order elliptic-curve group.
//!
//! Enable the `constraints` feature for R1CS gadgets.

use crate::Error;
use ark_std::rand::Rng;

#[cfg(feature = "constraints")]
pub mod constraints;
/// ElGamal encryption scheme.
pub mod elgamal;
#[cfg(feature = "constraints")]
pub use constraints::*;

/// An asymmetric (public-key) encryption scheme.
pub trait AsymmetricEncryptionScheme {
    /// Public parameters (e.g. group generators).
    type Parameters;
    /// The public encryption key.
    type PublicKey;
    /// The secret decryption key.
    type SecretKey;
    /// Randomness used during encryption.
    type Randomness;
    /// The plaintext message type.
    type Plaintext;
    /// The ciphertext type.
    type Ciphertext;

    /// Sample public parameters from `rng`.
    fn setup<R: Rng>(rng: &mut R) -> Result<Self::Parameters, Error>;

    /// Generate a fresh key pair `(public_key, secret_key)`.
    fn keygen<R: Rng>(
        pp: &Self::Parameters,
        rng: &mut R,
    ) -> Result<(Self::PublicKey, Self::SecretKey), Error>;

    /// Encrypt `message` under public key `pk` using randomness `r`.
    fn encrypt(
        pp: &Self::Parameters,
        pk: &Self::PublicKey,
        message: &Self::Plaintext,
        r: &Self::Randomness,
    ) -> Result<Self::Ciphertext, Error>;

    /// Decrypt `ciphertext` using secret key `sk`.
    fn decrypt(
        pp: &Self::Parameters,
        sk: &Self::SecretKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::Plaintext, Error>;
}
