use crate::config::Config;
use crate::sensors::SensorManager;
use crate::yara::YaraScanner;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{info, error, warn};
use std::time::SystemTime;

pub mod telemetry {
    tonic::include_proto!("telemetry");
}

use telemetry::telemetry_service_server::{TelemetryService, TelemetryServiceServer};
use telemetry::{StreamEventsRequest, TelemetryEvent, HealthCheckRequest, HealthCheckResponse};

pub struct Agent {
    config: Config,
}

impl Agent {
    pub async fn new(config: Config) -> Result<Self> {
        Ok(Self { config })
    }

    pub async fn run(self) -> Result<()> {
        info!("Initializing Rust Agent");

        // Initialize YARA scanner if enabled
        let yara_scanner = if self.config.yara.enabled {
            match YaraScanner::new(self.config.yara.rules_path.as_deref()) {
                Ok(scanner) => {
                    info!("YARA scanner initialized");
                    Some(scanner)
                }
                Err(e) => {
                    warn!("Failed to initialize YARA scanner: {}", e);
                    None
                }
            }
        } else {
            None
        };

        // Create event broadcast channel for distribution to multiple clients
        let (event_tx, _) = tokio::sync::broadcast::channel::<TelemetryEvent>(1000);
        
        // Create unbounded channel for sensors to send events
        let (sensor_tx, mut sensor_rx) = mpsc::unbounded_channel::<TelemetryEvent>();
        
        // Forward from sensor channel to broadcast
        let broadcast_tx = event_tx.clone();
        tokio::spawn(async move {
            while let Some(event) = sensor_rx.recv().await {
                let _ = broadcast_tx.send(event);
            }
        });

        // Start sensor manager
        let mut sensor_manager = SensorManager::new(
            self.config.sensors.clone(),
            yara_scanner,
            sensor_tx,
        )?;
        sensor_manager.start().await?;

        // Create gRPC service
        let service = TelemetryServiceImpl {
            event_broadcast: Arc::new(event_tx),
            config: Arc::new(self.config.clone()),
            start_time: SystemTime::now(),
        };

        // Start gRPC server
        let addr = self.config.grpc.listen_address.parse()?;
        info!("Starting gRPC server on {}", addr);

        let server = TelemetryServiceServer::new(service);
        tonic::transport::Server::builder()
            .add_service(server)
            .serve(addr)
            .await?;

        Ok(())
    }
}

struct TelemetryServiceImpl {
    event_broadcast: Arc<tokio::sync::broadcast::Sender<TelemetryEvent>>,
    config: Arc<Config>,
    start_time: SystemTime,
}

#[tonic::async_trait]
impl TelemetryService for TelemetryServiceImpl {
    type StreamEventsStream = ReceiverStream<Result<TelemetryEvent, Status>>;

    async fn stream_events(
        &self,
        request: Request<StreamEventsRequest>,
    ) -> Result<Response<Self::StreamEventsStream>, Status> {
        let req = request.into_inner();
        info!("New client connected: {}", req.client_id);

        // Create a receiver for this client
        let (tx, rx) = mpsc::channel::<Result<TelemetryEvent, Status>>(100);

        // Subscribe to broadcast channel
        let mut broadcast_rx = self.event_broadcast.subscribe();
        
        // Forward from broadcast to this client's stream
        tokio::spawn(async move {
            loop {
                match broadcast_rx.recv().await {
                    Ok(event) => {
                        if tx.send(Ok(event)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let uptime = self.start_time
            .elapsed()
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        Ok(Response::new(HealthCheckResponse {
            healthy: true,
            version: self.config.agent.version.clone(),
            uptime_seconds: uptime,
        }))
    }
}

