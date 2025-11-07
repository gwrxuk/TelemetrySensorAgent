mod config;
mod events;
mod sensors;
mod service;
mod yara;
mod security;

// Re-export telemetry module for convenience
pub use service::telemetry;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing::info;

#[derive(Parser)]
#[command(name = "rustagent")]
#[command(about = "Cross-platform telemetry sensor agent for AI security engine", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the telemetry agent
    Start {
        /// Configuration file path
        #[arg(short, long, default_value = "config.toml")]
        config: String,
        
        /// Enable verbose logging
        #[arg(short, long)]
        verbose: bool,
    },
    /// Run health check
    Health,
    /// Generate default configuration
    GenerateConfig {
        /// Output file path
        #[arg(short, long, default_value = "config.toml")]
        output: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Start { config, verbose } => {
            let log_level = if verbose { "debug" } else { "info" };
            tracing_subscriber::fmt()
                .with_env_filter(format!("rustagent={log_level},info"))
                .init();

            info!("Starting Rust Agent telemetry sensor");
            let config = config::Config::load(&config)?;
            
            let agent = service::Agent::new(config).await?;
            agent.run().await?;
        }
        Commands::Health => {
            println!("Health check endpoint - use gRPC client to check");
        }
        Commands::GenerateConfig { output } => {
            config::Config::generate_default(&output)?;
            println!("Generated default configuration at: {}", output);
        }
    }

    Ok(())
}

