//! Vector search CLI arguments.

use clap::Args as ClapArgs;

/// Search a derived vector index with an already embedded query vector.
#[derive(ClapArgs, Debug)]
#[command(author = "Zeta4G Team")]
#[command(about = "Database-aware raw vector search")]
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

    /// Derived vector index name.
    #[arg(long, default_value = "chunks")]
    pub index_name: String,

    /// Comma-separated finite f32 query vector values.
    #[arg(
        long,
        required = true,
        value_delimiter = ',',
        num_args = 1..,
        value_parser = parse_finite_f32
    )]
    pub vector: Vec<f32>,

    /// Maximum result count.
    #[arg(short, long, default_value = "10", value_parser = clap::value_parser!(u32).range(1..))]
    pub k: u32,

    /// Minimum similarity score.
    #[arg(long, value_parser = parse_finite_f32)]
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

fn parse_finite_f32(value: &str) -> Result<f32, String> {
    let value = value
        .parse::<f32>()
        .map_err(|error| format!("invalid floating-point value: {error}"))?;
    if value.is_finite() {
        Ok(value)
    } else {
        Err("value must be finite".to_string())
    }
}
