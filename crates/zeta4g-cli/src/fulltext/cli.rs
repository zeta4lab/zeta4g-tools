//! Database-aware Fulltext search CLI arguments.

use clap::Args as ClapArgs;

/// Search the active Fulltext generation of a logical database.
#[derive(ClapArgs, Debug)]
#[command(about = "Database-aware Fulltext search")]
#[command(version)]
pub struct Args {
    /// gRPC server address.
    #[arg(
        short = 'a',
        long,
        env = "ZETA4G_GRPC_ADDRESS",
        default_value = "127.0.0.1:9046"
    )]
    pub address: String,

    /// Logical database name.
    #[arg(long, env = "ZETA4G_DATABASE", default_value = "zeta4g")]
    pub database: String,

    /// Derived Fulltext index name.
    #[arg(long, default_value = "zeta4g")]
    pub index_name: String,

    /// Fulltext query.
    #[arg(long)]
    pub query: String,

    /// Maximum result count.
    #[arg(short, long, default_value = "10")]
    pub limit: u32,

    /// Minimum BM25 score.
    #[arg(long)]
    pub min_score: Option<f32>,

    /// Connection timeout in milliseconds.
    #[arg(long, env = "ZETA4G_CONNECT_TIMEOUT", default_value_t = 5_000)]
    pub connect_timeout: u64,

    /// Request timeout in milliseconds.
    #[arg(long, env = "ZETA4G_REQUEST_TIMEOUT", default_value_t = 300_000)]
    pub request_timeout: u64,

    /// Emit JSON.
    #[arg(long)]
    pub json: bool,
}
