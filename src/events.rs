use chrono::{DateTime, Utc};
use prost_types::Timestamp;
use std::collections::HashMap;

pub trait EventCapture {
    fn capture(&self) -> anyhow::Result<Vec<crate::service::telemetry::TelemetryEvent>>;
}

pub fn timestamp_to_proto(dt: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    }
}

pub fn generate_event_id() -> String {
    format!("evt-{}", uuid::Uuid::new_v4())
}

pub fn get_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "unknown".to_string())
}

pub mod process;
pub mod file;
pub mod network;

pub use process::ProcessSensor;
pub use file::FileSensor;
pub use network::NetworkSensor;

