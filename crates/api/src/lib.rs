//! The CRDs of the operator. Pure types: `serde`/`schemars` derives and
//! the kit's shared field types, no client code. Doc comments become the
//! CRD schema descriptions (`crdgen` → `deploy/crd/`).
//!
//! The kinds' Rust types carry their kind's name (`NetbirdInstance`…);
//! the workspace uses the instances through short re-exports,
//! [`Instance`] and [`LocalInstance`].

pub mod account_settings;
pub mod common;
pub mod group;
pub mod identity_provider;
pub mod instance;
pub mod local_instance;
pub mod nameserver_group;
pub mod namespace_policy;
pub mod network;
pub mod policy;
pub mod route;
pub mod setup_key;
pub mod status;

/// API group shared by every CRD of this operator.
pub const GROUP: &str = "netbird.weebo.io";

/// The kit's common annotations under [`GROUP`]:
/// `netbird.weebo.io/force-orphan` (release a CR without
/// cleanup), `allow-disruptive-update`, `rotate-secret`, `import-pending`.
pub const ANNOTATIONS: weebo_kit_api::Annotations = weebo_kit_api::Annotations::new(GROUP);

/// The annotation naming the CR that emitted a Kubernetes `Secret`.
pub const SECRET_OWNER_ANNOTATION: &str = "netbird.weebo.io/owner";

pub use account_settings::NetbirdAccountSettings;
pub use group::NetbirdGroup;
pub use identity_provider::NetbirdIdentityProvider;
pub use instance::Instance;
pub use local_instance::LocalInstance;
pub use nameserver_group::NetbirdNameserverGroup;
pub use namespace_policy::NetbirdNamespacePolicy;
pub use network::NetbirdNetwork;
pub use policy::NetbirdPolicy;
pub use route::NetbirdRoute;
pub use setup_key::NetbirdSetupKey;
pub use status::Status;
