# Rust Agent - Telemetry Sensor

A lightweight, cross-platform telemetry sensor agent built in Rust that captures process, file, and network events for AI-powered security engines. This agent demonstrates production-ready Rust code with async/Tokio, gRPC streaming, YARA integration, and security analysis capabilities.

## Features

- **Process Monitoring**: Real-time process lifecycle event capture (start, exit, fork, exec)
- **File System Monitoring**: File create, modify, delete, read, and execute events
- **Network Monitoring**: Connection establishment, data transfer, and DNS query events
- **YARA Integration**: Pattern matching for security threat detection
- **gRPC Streaming**: High-performance event streaming to AI security engines
- **Security Analysis**: Risk scoring and threat indicator detection
- **Anti-Tamper**: Configurable integrity checking (framework ready)
- **Cross-Platform**: Designed for Linux, macOS, and Windows (with platform-specific implementations)

## Architecture

```
┌─────────────────┐
│   Sensors       │
│  (Process/File/ │───► Event Channel ───► gRPC Service ───► AI Engine
│   Network)      │        │
└─────────────────┘        │
                           ▼
                    YARA Scanner
                    Security Analyzer
```

## Project Structure

```
rustagent/
├── proto/              # Protobuf definitions
│   └── telemetry.proto
├── src/
│   ├── main.rs        # CLI entry point
│   ├── config.rs      # Configuration management
│   ├── events/        # Event capture modules
│   │   ├── process.rs
│   │   ├── file.rs
│   │   └── network.rs
│   ├── sensors.rs     # Sensor management
│   ├── service.rs     # gRPC service implementation
│   ├── yara.rs        # YARA integration
│   └── security.rs    # Security analysis
├── build.rs           # Protobuf build script
└── Cargo.toml
```

## Dependencies

- **Tokio**: Async runtime for high-performance I/O
- **Tonic**: gRPC framework for Rust
- **Prost**: Protobuf code generation
- **YARA**: Pattern matching engine
- **sysinfo**: Cross-platform system information
- **rustls**: TLS/SSL support for mTLS

## Building

### Prerequisites

1. **Rust** (1.70+): Install from [rustup.rs](https://rustup.rs/)
2. **Protocol Buffers Compiler**: 
   - macOS: `brew install protobuf`
   - Linux: `apt-get install protobuf-compiler` or `yum install protobuf-compiler`
   - Windows: Download from [protobuf releases](https://github.com/protocolbuffers/protobuf/releases)

3. **YARA Library** (optional, for YARA scanning feature):
   - macOS: `brew install yara`
   - Linux: `apt-get install libyara-dev` or `yum install yara-devel`
   - Windows: Build from [yara-python](https://github.com/VirusTotal/yara-python)
   
   Note: If YARA is not installed, build without the `yara` feature:
   ```bash
   cargo build --release
   ```
   
   To build with YARA support:
   ```bash
   cargo build --release --features yara
   ```

### Build Commands

```bash
# Generate default configuration
cargo run -- generate-config

# Build in release mode
cargo build --release

# Run with default config
cargo run -- start

# Run with custom config
cargo run -- start --config config.toml --verbose
```

## Configuration

Generate a default configuration file:

```bash
cargo run -- generate-config
```

Edit `config.toml` to customize:

```toml
[agent]
hostname = "my-host"
client_id = "agent-12345"
version = "0.1.0"
buffer_size = 1000

[grpc]
listen_address = "0.0.0.0:50051"
max_concurrent_streams = 100

[grpc.tls]
enabled = false
# cert_path = "/path/to/cert.pem"
# key_path = "/path/to/key.pem"
# ca_cert_path = "/path/to/ca.pem"

[sensors.process]
enabled = true
interval_ms = 1000

[sensors.file]
enabled = true
interval_ms = 500

[sensors.network]
enabled = true
interval_ms = 1000

[security.anti_tamper]
enabled = true
integrity_check_interval_sec = 60
alert_on_tamper = true

[security.risk_scoring]
enabled = true
threshold = 50

[yara]
enabled = true
rules_path = "./rules"
scan_on_process = true
scan_on_file = true
```

## Usage

### Start the Agent

```bash
cargo run -- start --config config.toml
```

### gRPC Client Example

The agent exposes a gRPC service that streams telemetry events. Example client code:

```rust
use telemetry::telemetry_service_client::TelemetryServiceClient;
use telemetry::StreamEventsRequest;

let mut client = TelemetryServiceClient::connect("http://[::1]:50051").await?;
let request = StreamEventsRequest {
    client_id: "client-1".to_string(),
    timestamp: chrono::Utc::now().timestamp(),
    event_types: vec![],
};

let mut stream = client.stream_events(request).await?.into_inner();
while let Some(event) = stream.message().await? {
    println!("Received event: {:?}", event);
}
```

## YARA Rules

Place YARA rule files (`.yar`) in the `rules/` directory. The agent will automatically load and apply them to process and file events.

Example rule (`rules/example.yar`):

```yara
rule SuspiciousProcess {
    meta:
        description = "Detects suspicious process patterns"
    strings:
        $s1 = "cmd.exe /c" nocase
        $s2 = "powershell -enc" nocase
    condition:
        any of them
}
```

## Platform-Specific Features

### Linux
- Uses `sysinfo` for process monitoring
- File monitoring would use `inotify` (implementation ready)
- Network monitoring would use eBPF or netlink sockets (framework ready)

### macOS
- Uses `sysinfo` for process monitoring
- File monitoring would use FSEvents (framework ready)
- Network monitoring would use system extensions (framework ready)

### Windows
- Process/File monitoring would use ETW (Event Tracing for Windows)
- Network monitoring would use WFP (Windows Filtering Platform)
- Framework ready for ETW integration

## Security Features

- **Risk Scoring**: Analyzes events and assigns risk scores based on heuristics
- **Threat Indicators**: Detects suspicious patterns (e.g., download-and-execute, unusual ports)
- **YARA Matching**: Real-time pattern matching against security rules
- **Event Correlation**: Tracks relationships between processes, files, and network connections

## Performance

- **Async I/O**: Built on Tokio for high-throughput event processing
- **Zero-Copy**: Protobuf serialization minimizes allocations
- **Efficient Batching**: Events are buffered and streamed efficiently
- **Resource Aware**: Configurable intervals prevent system overload

## Development

### Running Tests

```bash
cargo test
```

### Code Formatting

```bash
cargo fmt
```

### Linting

```bash
cargo clippy
```

## Future Enhancements

- [ ] eBPF integration for Linux kernel-level event capture
- [ ] ETW integration for Windows event tracing
- [ ] CO-RE eBPF support for portability
- [ ] mTLS authentication for gRPC
- [ ] Advanced anti-tamper mechanisms
- [ ] Process tree reconstruction
- [ ] File integrity monitoring with cryptographic hashing
- [ ] Network packet inspection
- [ ] Integration with threat intelligence feeds

## License

MIT OR Apache-2.0

## Contributing

This is a demonstration project showcasing Rust programming capabilities for telemetry and security monitoring. The codebase demonstrates:

- Advanced Rust patterns (async/await, lifetimes, error handling)
- Production-ready architecture
- Cross-platform considerations
- Security best practices
- Performance optimization techniques

