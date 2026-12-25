//! aza identity: one account that signs in everywhere, without an accounts server.
//!
//! This crate holds the protocol objects and the checks every reader makes, and the client
//! library: the aza app ([`aza_app`]), app clients ([`client`]), apps checking certificates
//! ([`app`]), hosted-master providers ([`provider`]) and the HTTP client for nodes ([`node`]).
//! An app's data moves through its journal ([`journal`]), its fields merged by [`merge`].
//! Reading change logs, deterministic CBOR, Merkle trees, names in paths and proof of work come
//! from the Verus-verified `aza-core`.
pub use aza_core;
pub use aza_core::cbor::Value;
pub use aza_core::merge;

pub mod backup;
pub mod certificate;
pub mod change;
pub mod crypto;
pub mod data;
pub mod error;
pub mod handle;
pub mod identity;
pub mod journal;
pub mod message;
pub mod moving;
pub mod node;
pub mod profile;
pub mod record;
#[cfg(feature = "client")]
pub mod saved;
pub mod work;

pub use error::{Error, Result};

#[cfg(feature = "client")]
pub mod app;
#[cfg(feature = "client")]
pub mod aza_app;
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
pub mod provider;
