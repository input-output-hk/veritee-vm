//! Provider evidence collection and cryptographic verification.

#[cfg(feature = "nitro-tpm-verification")]
pub mod nitro_tpm;

#[cfg(feature = "nitro-tpm-verification")]
pub mod aws_measurements;
