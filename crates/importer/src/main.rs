//! `weebo-netbird-importer`: binds the CRs annotated
//! `netbird.weebo.io/import-pending: "<NetBird id>"` to those NetBird
//! objects (RFC 0010, D14) — see the `importer` crate.

use anyhow::Context;
use application::use_cases::import::Options;
use clap::Parser;
use importer::{Importer, RunOptions};
use kube::Client;

#[derive(Parser, Debug)]
#[command(
    name = "weebo-netbird-importer",
    version,
    about = "Bind the CRs annotated netbird.weebo.io/import-pending to the NetBird objects they name"
)]
struct Args {
    /// Report what would be adopted, and the drift the first reconcile
    /// would correct; change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Import a setup key whose secret targets hold no value: the operator
    /// then issues a new key (D26). Without it, such a key is refused.
    #[arg(long)]
    rotate: bool,
    /// Only the CRs of this namespace (cluster-scoped kinds are always
    /// imported).
    #[arg(long, short)]
    namespace: Option<String>,
    /// A token of the operator's ServiceAccount, for the Vault Kubernetes
    /// auth (setup keys with a Vault target), e.g. from
    /// `kubectl create token <operator ServiceAccount> -n <namespace>`.
    #[arg(long, env = "VAULT_JWT_FILE")]
    vault_jwt_file: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Err: a provider is already installed, which is as good.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let args = Args::parse();
    let vault_jwt = match &args.vault_jwt_file {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?
                .trim()
                .to_string(),
        ),
        None => None,
    };
    let client = Client::try_default()
        .await
        .context("connecting to Kubernetes")?;
    let report = Importer::new(client)
        .run(&RunOptions {
            dry_run: args.dry_run,
            import: Options {
                rotate: args.rotate,
            },
            namespace: args.namespace,
            vault_jwt,
        })
        .await;
    for line in &report.lines {
        println!("{line}");
    }
    let s = report.summary;
    if args.dry_run {
        eprintln!(
            "{} can be adopted, {} refused (dry run)",
            report.planned, s.failed
        );
    } else {
        eprintln!(
            "{} adopted, {} already adopted, {} refused",
            s.adopted, s.skipped, s.failed
        );
    }
    anyhow::ensure!(s.failed == 0, "{} CR(s) could not be imported", s.failed);
    Ok(())
}
