//! Digital signature schemes.
//!
//! A signature scheme allows a signer to authenticate a message so that any
//! verifier who knows the signer's public key can check the signature.
//!
//! # Implementations
//!
//! * [`schnorr`] – Schnorr signatures over a prime-order group, with
//!   support for public-key and signature randomization.
//!
//! Enable the `constraints` feature for R1CS gadgets.

use crate::Error;
use ark_serialize::CanonicalSerialize;
use ark_std::{hash::Hash, rand::Rng};

#[cfg(feature = "constraints")]
pub mod constraints;
#[cfg(feature = "constraints")]
pub use constraints::*;

/// Schnorr signature scheme.
pub mod schnorr;

/// A digital signature scheme with optional key/signature randomization.
pub trait SignatureScheme {
    /// Public parameters shared by all users (e.g. group generators).
    type Parameters: Clone + Send + Sync;
    /// A public verification key.
    type PublicKey: CanonicalSerialize + Hash + Eq + Clone + Default + Send + Sync;
    /// A secret signing key.
    type SecretKey: CanonicalSerialize + Clone + Default;
    /// A signature value.
    type Signature: Clone + Default + Send + Sync;

    /// Sample public parameters from `rng`.
    fn setup<R: Rng>(rng: &mut R) -> Result<Self::Parameters, Error>;

    /// Generate a fresh key pair `(public_key, secret_key)`.
    fn keygen<R: Rng>(
        pp: &Self::Parameters,
        rng: &mut R,
    ) -> Result<(Self::PublicKey, Self::SecretKey), Error>;

    /// Sign `message` with the secret key `sk`.
    fn sign<R: Rng>(
        pp: &Self::Parameters,
        sk: &Self::SecretKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self::Signature, Error>;

    /// Verify `signature` on `message` against the public key `pk`.
    ///
    /// Returns `Ok(true)` if the signature is valid.
    fn verify(
        pp: &Self::Parameters,
        pk: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<bool, Error>;

    /// Randomize a public key with the given `randomness` bytes.
    fn randomize_public_key(
        pp: &Self::Parameters,
        public_key: &Self::PublicKey,
        randomness: &[u8],
    ) -> Result<Self::PublicKey, Error>;

    /// Randomize a signature with the given `randomness` bytes.
    fn randomize_signature(
        pp: &Self::Parameters,
        signature: &Self::Signature,
        randomness: &[u8],
    ) -> Result<Self::Signature, Error>;
}

#[cfg(test)]
mod test {
    use crate::signature::*;
    use ark_ec::AdditiveGroup;
    use ark_ed_on_bls12_381::EdwardsProjective as JubJub;
    use ark_std::{test_rng, UniformRand};
    use blake2::Blake2s256 as Blake2s;

    fn sign_and_verify<S: SignatureScheme>(message: &[u8]) {
        let rng = &mut test_rng();
        let parameters = S::setup::<_>(rng).unwrap();
        let (pk, sk) = S::keygen(&parameters, rng).unwrap();
        let sig = S::sign(&parameters, &sk, &message, rng).unwrap();
        assert!(S::verify(&parameters, &pk, &message, &sig).unwrap());
    }

    fn failed_verification<S: SignatureScheme>(message: &[u8], bad_message: &[u8]) {
        let rng = &mut test_rng();
        let parameters = S::setup::<_>(rng).unwrap();
        let (pk, sk) = S::keygen(&parameters, rng).unwrap();
        let sig = S::sign(&parameters, &sk, message, rng).unwrap();
        assert!(!S::verify(&parameters, &pk, bad_message, &sig).unwrap());
    }

    fn randomize_and_verify<S: SignatureScheme>(message: &[u8], randomness: &[u8]) {
        let rng = &mut test_rng();
        let parameters = S::setup::<_>(rng).unwrap();
        let (pk, sk) = S::keygen(&parameters, rng).unwrap();
        let sig = S::sign(&parameters, &sk, message, rng).unwrap();
        assert!(S::verify(&parameters, &pk, message, &sig).unwrap());
        let randomized_pk = S::randomize_public_key(&parameters, &pk, randomness).unwrap();
        let randomized_sig = S::randomize_signature(&parameters, &sig, randomness).unwrap();
        assert!(S::verify(&parameters, &randomized_pk, &message, &randomized_sig).unwrap());
    }

    #[test]
    fn schnorr_signature_test() {
        let message = "Hi, I am a Schnorr signature!";
        let rng = &mut test_rng();
        sign_and_verify::<schnorr::Schnorr<JubJub, Blake2s>>(message.as_bytes());
        failed_verification::<schnorr::Schnorr<JubJub, Blake2s>>(
            message.as_bytes(),
            "Bad message".as_bytes(),
        );
        let mut random_scalar_bytes = Vec::new();
        let random_scalar = <JubJub as AdditiveGroup>::Scalar::rand(rng);
        random_scalar
            .serialize_compressed(&mut random_scalar_bytes)
            .unwrap();
        randomize_and_verify::<schnorr::Schnorr<JubJub, Blake2s>>(
            message.as_bytes(),
            &random_scalar_bytes.as_slice(),
        );
    }
}
