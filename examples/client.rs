// Example gRPC client for testing the telemetry agent
use telemetry::telemetry_service_client::TelemetryServiceClient;
use telemetry::{StreamEventsRequest, EventType};

pub mod telemetry {
    tonic::include_proto!("telemetry");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let mut client = TelemetryServiceClient::connect("http://[::1]:50051").await?;

    // Health check
    let request = tonic::Request::new(telemetry::HealthCheckRequest {});
    let response = client.health_check(request).await?;
    println!("Health: {:?}", response.get_ref());

    // Stream events
    let request = StreamEventsRequest {
        client_id: "example-client".to_string(),
        timestamp: chrono::Utc::now().timestamp(),
        event_types: vec![
            EventType::EventTypeProcess as i32,
            EventType::EventTypeFile as i32,
            EventType::EventTypeNetwork as i32,
        ],
    };

    let mut stream = client.stream_events(tonic::Request::new(request)).await?.into_inner();

    println!("Connected, waiting for events...");
    while let Some(event) = stream.message().await? {
        println!("Received event: ID={}, Type={:?}", 
            event.event_id,
            event.event.as_ref().map(|e| format!("{:?}", e))
        );
        
        if let Some(security) = event.security {
            if security.suspicious {
                println!("  ⚠️  SUSPICIOUS: Risk score={}, Indicators={:?}", 
                    security.risk_score,
                    security.threat_indicators
                );
            }
        }
    }

    Ok(())
}

