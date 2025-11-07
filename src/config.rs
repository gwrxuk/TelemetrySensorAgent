use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub agent: AgentConfig,
    pub grpc: GrpcConfig,
    pub sensors: SensorsConfig,
    pub security: SecurityConfig,
    pub yara: YaraConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub hostname: Option<String>,
    pub client_id: String,
    pub version: String,
    pub buffer_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcConfig {
    pub listen_address: String,
    pub tls: TlsConfig,
    pub max_concurrent_streams: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub ca_cert_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorsConfig {
    pub process: SensorConfig,
    pub file: SensorConfig,
    pub network: SensorConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorConfig {
    pub enabled: bool,
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub anti_tamper: AntiTamperConfig,
    pub risk_scoring: RiskScoringConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiTamperConfig {
    pub enabled: bool,
    pub integrity_check_interval_sec: u64,
    pub alert_on_tamper: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScoringConfig {
    pub enabled: bool,
    pub threshold: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraConfig {
    pub enabled: bool,
    pub rules_path: Option<String>,
    pub scan_on_process: bool,
    pub scan_on_file: bool,
}

impl Config {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let content = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn generate_default(path: &str) -> anyhow::Result<()> {
        let default = Config::default();
        let toml = toml::to_string_pretty(&default)?;
        fs::write(path, toml)?;
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            agent: AgentConfig {
                hostname: None,
                client_id: format!("agent-{}", uuid::Uuid::new_v4()),
                version: env!("CARGO_PKG_VERSION").to_string(),
                buffer_size: 1000,
            },
            grpc: GrpcConfig {
                listen_address: "0.0.0.0:50051".to_string(),
                tls: TlsConfig {
                    enabled: false,
                    cert_path: None,
                    key_path: None,
                    ca_cert_path: None,
                },
                max_concurrent_streams: Some(100),
            },
            sensors: SensorsConfig {
                process: SensorConfig {
                    enabled: true,
                    interval_ms: Some(1000),
                },
                file: SensorConfig {
                    enabled: true,
                    interval_ms: Some(500),
                },
                network: SensorConfig {
                    enabled: true,
                    interval_ms: Some(1000),
                },
            },
            security: SecurityConfig {
                anti_tamper: AntiTamperConfig {
                    enabled: true,
                    integrity_check_interval_sec: 60,
                    alert_on_tamper: true,
                },
                risk_scoring: RiskScoringConfig {
                    enabled: true,
                    threshold: 50,
                },
            },
            yara: YaraConfig {
                enabled: true,
                rules_path: Some("./rules".to_string()),
                scan_on_process: true,
                scan_on_file: true,
            },
        }
    }
}

