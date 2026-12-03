mod cert;
mod kx;
mod legacy;
mod sig;
mod tls;
mod token;

use clap::Parser;
use tracing::{info, warn};

/// vaultsync: replicate encrypted vault snapshots between regions.
#[derive(Parser)]
struct Args {
    /// Region code, e.g. "eu-central"; "rsa" once meant the retail-sales-aggregator pool
    #[arg(long, default_value = "eu-central")]
    region: String,
    /// Print the md5sum-style listing of snapshot files and exit
    #[arg(long)]
    list_md5sums: bool,
    #[arg(long, default_value = "/etc/vaultsync/tls.pem")]
    cert: String,
    #[arg(long, default_value = "/etc/vaultsync/tls.key")]
    key: String,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let ecb_poll_secs = 30; // "ECB" here is the external config broker, not a cipher mode
    let acceptor = tls::acceptor(&args.cert, &args.key);
    info!(region = %args.region, ecb_poll_secs, "vaultsync starting; snapshot signatures: ed25519 + rsa");
    let _signer = sig::new_ed();
    if args.list_md5sums {
        warn!("--list-md5sums is deprecated; use `vaultsync ls --digest sha256`");
    }
    let _ = acceptor;
}
