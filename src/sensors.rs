use crate::config::SensorsConfig;
use crate::events::{ProcessSensor, FileSensor, NetworkSensor};
use crate::yara::YaraScanner;
use crate::service::telemetry;
use anyhow::Result;
use tokio::time::{interval, Duration};
use tracing::info;
use std::sync::{Arc, Mutex};

pub struct SensorManager {
    process_sensor: Option<Arc<Mutex<ProcessSensor>>>,
    file_sensor: Option<FileSensor>,
    network_sensor: Option<Arc<Mutex<NetworkSensor>>>,
    event_sender: tokio::sync::mpsc::UnboundedSender<telemetry::TelemetryEvent>,
}

impl SensorManager {
    pub fn new(
        config: SensorsConfig,
        yara_scanner: Option<YaraScanner>,
        event_sender: tokio::sync::mpsc::UnboundedSender<telemetry::TelemetryEvent>,
    ) -> Result<Self> {
        let process_sensor = if config.process.enabled {
            Some(Arc::new(Mutex::new(ProcessSensor::new(
                config.process, 
                yara_scanner.as_ref().map(|_| {
                    // Clone yara scanner reference - simplified for now
                    YaraScanner::new(None).ok()
                }).flatten()
            ))))
        } else {
            None
        };

        let file_sensor = if config.file.enabled {
            Some(FileSensor::new(config.file, yara_scanner))
        } else {
            None
        };

        let network_sensor = if config.network.enabled {
            Some(Arc::new(Mutex::new(NetworkSensor::new(config.network))))
        } else {
            None
        };

        Ok(Self {
            process_sensor,
            file_sensor,
            network_sensor,
            event_sender,
        })
    }

    pub async fn start(&mut self) -> Result<()> {
        info!("Starting sensor manager");

        // Start process sensor
        if let Some(ref sensor) = self.process_sensor {
            let sensor = Arc::clone(sensor);
            let sender = self.event_sender.clone();
            let interval_duration = Duration::from_millis(1000);
            tokio::spawn(async move {
                let mut interval = interval(interval_duration);
                loop {
                    interval.tick().await;
                    if let Ok(mut s) = sensor.lock() {
                        if let Ok(events) = s.refresh() {
                            for event in events {
                                let _ = sender.send(event);
                            }
                        }
                    }
                }
            });
        }

        // Start file sensor
        if let Some(ref sensor) = self.file_sensor {
            // File sensor would use platform-specific file watchers
            // For now, just log
            info!("File sensor enabled (platform-specific implementation needed)");
        }

        // Start network sensor
        if let Some(ref sensor) = self.network_sensor {
            let sensor = Arc::clone(sensor);
            let sender = self.event_sender.clone();
            let interval_duration = Duration::from_millis(1000);
            tokio::spawn(async move {
                let mut interval = interval(interval_duration);
                loop {
                    interval.tick().await;
                    if let Ok(mut s) = sensor.lock() {
                        if let Ok(events) = s.refresh() {
                            for event in events {
                                let _ = sender.send(event);
                            }
                        }
                    }
                }
            });
        }

        Ok(())
    }
}

