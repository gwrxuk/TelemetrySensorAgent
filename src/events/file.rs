use crate::config::SensorConfig;
use crate::events::{EventCapture, generate_event_id, get_hostname, timestamp_to_proto};
use crate::yara::YaraScanner;
use crate::security::SecurityAnalyzer;
use anyhow::Result;
use chrono::Utc;
use crate::service::telemetry::{FileEvent, FileEventType, FileType, TelemetryEvent, SecurityMetadata};

pub struct FileSensor {
    config: SensorConfig,
    yara_scanner: Option<YaraScanner>,
    security_analyzer: SecurityAnalyzer,
    // In a real implementation, this would use platform-specific file watchers
    // For Linux: inotify, for macOS: FSEvents, for Windows: ReadDirectoryChangesW
    watched_paths: Vec<String>,
}

impl FileSensor {
    pub fn new(config: SensorConfig, yara_scanner: Option<YaraScanner>) -> Self {
        Self {
            config,
            yara_scanner,
            security_analyzer: SecurityAnalyzer::new(),
            watched_paths: vec![],
        }
    }

    pub fn add_watch_path(&mut self, path: String) {
        self.watched_paths.push(path);
    }

    fn capture_file_event(
        &self,
        path: &str,
        event_type: FileEventType,
        pid: Option<i32>,
    ) -> Result<TelemetryEvent> {
        let canonical_path = std::fs::canonicalize(path)
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_string()))
            .unwrap_or_else(|| path.to_string());

        let metadata = std::fs::metadata(path).ok();
        // Prost generates: Unspecified = 0, Regular = 1, Directory = 2, Symlink = 3
        let file_type = if metadata.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
            FileType::Directory as i32
        } else if metadata.as_ref().map(|m| m.is_symlink()).unwrap_or(false) {
            FileType::Symlink as i32
        } else {
            FileType::Regular as i32
        };

        let size = metadata.as_ref().map(|m| m.len() as i64).unwrap_or(0);
        
        // Hash calculation (would be async in production)
        let hash_sha256 = if file_type == FileType::Regular as i32 {
            calculate_file_hash(path).unwrap_or_default()
        } else {
            String::new()
        };

        // Security analysis
        let mut security = self.security_analyzer.analyze_file(path, &hash_sha256);

        // YARA scanning if enabled
        if let Some(ref scanner) = self.yara_scanner {
            if let Ok(matches) = scanner.scan_file(path) {
                if !matches.is_empty() {
                    security.yara_match = true;
                    security.yara_matches = matches;
                    security.suspicious = true;
                }
            }
        }

        Ok(TelemetryEvent {
            event_id: generate_event_id(),
            timestamp: timestamp_to_proto(Utc::now()).seconds,
            hostname: get_hostname(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            event: Some(crate::service::telemetry::telemetry_event::Event::FileEvent(
                FileEvent {
                    event_type: event_type.into(),
                    path: path.to_string(),
                    canonical_path,
                    file_type,
                    size,
                    hash_sha256,
                    process_pid: pid.unwrap_or(0),
                    process_command: String::new(),
                    access_flags: Some(crate::service::telemetry::FileAccessFlags {
                        read: true,
                        write: event_type == FileEventType::FileModify || event_type == FileEventType::FileCreate,
                        execute: event_type == FileEventType::FileExecute,
                    }),
                    timestamp: timestamp_to_proto(Utc::now()).seconds,
                },
            )),
            security: Some(security),
        })
    }
}

fn calculate_file_hash(path: &str) -> Result<String> {
    use sha2::{Sha256, Digest};
    use std::fs::File;
    use std::io::Read;
    
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    
    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    
    Ok(format!("{:x}", hasher.finalize()))
}

impl EventCapture for FileSensor {
    fn capture(&self) -> Result<Vec<TelemetryEvent>> {
        // In a real implementation, this would return events from file watchers
        // For demonstration, return empty
        Ok(vec![])
    }
}

