//! Outbound adapters: the NetBird gateway implementing
//! `application::ports::RemoteGateway`, the factories building one gateway
//! and one secret store per `NetbirdInstance` or `NetbirdLocalInstance`,
//! and the cluster reads (`ClusterReader`, `PolicySource`).

pub mod cluster_reader;
pub mod gateway_factory;
pub mod metered;
pub mod netbird_gateway;
pub mod secret_store_factory;

pub use cluster_reader::KubeClusterReader;
pub use gateway_factory::{NetbirdGatewayFactory, OperatorInstances};
pub use metered::MeteredGateway;
pub use netbird_gateway::NetbirdGateway;
pub use secret_store_factory::{NetbirdSecretStoreFactory, vault_config};
