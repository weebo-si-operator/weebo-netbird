//! Pure domain of the operator: no Kubernetes, no HTTP — only the kit's
//! building blocks. What the operator decides without I/O lives here: the
//! NetBird objects it owns and how they drift ([`model`]), the namespace
//! allow-list ([`allow_list`]), the spec checks ([`validate`]), the
//! supported versions ([`version`]) and its token's renewal ([`token`]).

pub mod allow_list;
pub mod error;
pub mod model;
pub mod token;
pub mod validate;
pub mod version;

/// Comparing the desired state with the remote one before writing: only
/// what drifted is sent, nothing when nothing did.
pub use weebo_kit_domain::drift::{self, Drift, RemoteWrite};

/// A `Ready: False` cause, carrying one of this operator's reason codes.
pub type Failure = weebo_kit_domain::Failure<error::ReasonCode>;
/// A non-blocking condition shown next to `Ready: True`.
pub type Advisory = weebo_kit_domain::Advisory<error::ReasonCode>;
