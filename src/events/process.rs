use crate::config::SensorConfig;
use crate::events::{EventCapture, generate_event_id, get_hostname, timestamp_to_proto};
use crate::yara::YaraScanner;
use crate::security::SecurityAnalyzer;
use anyhow::Result;
use chrono::Utc;
use std::collections::HashMap;
use sysinfo::{System, Pid, Process};
use crate::service::telemetry::{ProcessEvent, ProcessEventType, TelemetryEvent, SecurityMetadata};

pub struct ProcessSensor {
    system: System,
    config: SensorConfig,
    yara_scanner: Option<YaraScanner>,
    security_analyzer: SecurityAnalyzer,
    last_scan: std::collections::HashMap<i32, u64>,
}

impl ProcessSensor {
    pub fn new(config: SensorConfig, yara_scanner: Option<YaraScanner>) -> Self {
        let mut system = System::new();
        system.refresh_processes();
        
        Self {
            system,
            config,
            yara_scanner,
            security_analyzer: SecurityAnalyzer::new(),
            last_scan: std::collections::HashMap::new(),
        }
    }

    fn capture_process_start(&mut self, pid: Pid) -> Result<Option<TelemetryEvent>> {
        if let Some(process) = self.system.process(pid) {
            let pid_int = pid.as_u32() as i32;
            let ppid_int = process.parent().map(|p| p.as_u32() as i32).unwrap_or(0);
            
            let cmd = process.name().to_string();
            let args: Vec<String> = process.cmd().to_vec();
            
            // Security analysis
            let mut security = self.security_analyzer.analyze_process(
                &cmd,
                &args,
                pid_int,
            );

            // YARA scanning if enabled
            if let Some(ref scanner) = self.yara_scanner {
                if let Ok(matches) = scanner.scan_process(pid_int) {
                    if !matches.is_empty() {
                        security.yara_match = true;
                        security.yara_matches = matches;
                        security.suspicious = true;
                    }
                }
            }

            let exe_path = process.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
            let cwd = process.cwd().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();

            let event = TelemetryEvent {
                event_id: generate_event_id(),
                timestamp: timestamp_to_proto(Utc::now()).seconds,
                hostname: get_hostname(),
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                event: Some(crate::service::telemetry::telemetry_event::Event::ProcessEvent(
                    ProcessEvent {
                        event_type: ProcessEventType::ProcessStart.into(),
                        pid: pid_int,
                        ppid: ppid_int,
                        command: cmd.clone(),
                        arguments: args.clone(),
                        executable_path: exe_path,
                        working_directory: cwd,
                        user: process.user_id().map(|u| format!("{:?}", u)).unwrap_or_default(),
                        environment: HashMap::new(), // Would need platform-specific implementation
                        start_time: process.start_time() as i64,
                        exit_code: 0,
                        tree: None,
                    },
                )),
                security: Some(security),
            };

            Ok(Some(event))
        } else {
            Ok(None)
        }
    }
}

impl EventCapture for ProcessSensor {
    fn capture(&self) -> Result<Vec<TelemetryEvent>> {
        // This would be called periodically
        // For now, return empty - actual implementation would track process changes
        Ok(vec![])
    }
}

impl ProcessSensor {
    pub fn refresh(&mut self) -> Result<Vec<TelemetryEvent>> {
        let mut events = Vec::new();
        
        // Refresh system state
        self.system.refresh_processes();
        
        // Collect PIDs first to avoid borrow checker issues
        let pids: Vec<Pid> = self.system.processes().keys().copied().collect();
        
        // Detect new processes
        for pid in pids {
            let pid_int = pid.as_u32() as i32;
            let start_time = self.system.process(pid)
                .map(|p| p.start_time())
                .unwrap_or(0);
            
            // Check if this is a new process we haven't seen
            if !self.last_scan.contains_key(&pid_int) {
                if let Ok(Some(event)) = self.capture_process_start(pid) {
                    events.push(event);
                }
            }
            
            self.last_scan.insert(pid_int, start_time);
        }
        
        // Clean up old entries (processes that no longer exist)
        let current_pids: Vec<i32> = self.system.processes().keys().map(|p| p.as_u32() as i32).collect();
        self.last_scan.retain(|&pid, _| current_pids.contains(&pid));
        
        Ok(events)
    }
}

