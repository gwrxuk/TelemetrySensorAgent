use crate::service::telemetry::{SecurityMetadata, YaraMatch};
use std::collections::HashSet;

pub struct SecurityAnalyzer {
    suspicious_paths: HashSet<String>,
    suspicious_ips: HashSet<String>,
    suspicious_ports: HashSet<i32>,
}

impl SecurityAnalyzer {
    pub fn new() -> Self {
        let mut suspicious_paths = HashSet::new();
        // Add common suspicious paths
        suspicious_paths.insert("/tmp/".to_string());
        suspicious_paths.insert("/var/tmp/".to_string());
        
        let mut suspicious_ports = HashSet::new();
        suspicious_ports.insert(4444); // Common backdoor port
        suspicious_ports.insert(31337); // Elite port
        
        Self {
            suspicious_paths,
            suspicious_ips: HashSet::new(),
            suspicious_ports,
        }
    }

    pub fn analyze_process(&self, command: &str, args: &[String], pid: i32) -> SecurityMetadata {
        let mut risk_score = 0;
        let mut threat_indicators = Vec::new();
        let mut suspicious = false;

        // Check for suspicious command patterns
        let cmd_lower = command.to_lowercase();
        if cmd_lower.contains("nc ") || cmd_lower.contains("netcat") {
            risk_score += 30;
            threat_indicators.push("netcat_usage".to_string());
            suspicious = true;
        }

        if cmd_lower.contains("wget") || cmd_lower.contains("curl") {
            // Check if downloading and executing
            let args_str = args.join(" ");
            if args_str.contains("http") && (args_str.contains("bash") || args_str.contains("sh")) {
                risk_score += 50;
                threat_indicators.push("download_and_execute".to_string());
                suspicious = true;
            }
        }

        // Check for unusual process tree depth
        if pid < 100 {
            // Early PIDs might be system processes, but could also be suspicious
            risk_score += 10;
        }

        SecurityMetadata {
            yara_match: false,
            yara_matches: vec![],
            risk_score: risk_score.min(100),
            threat_indicators,
            suspicious,
        }
    }

    pub fn analyze_file(&self, path: &str, _hash: &str) -> SecurityMetadata {
        let mut risk_score = 0;
        let mut threat_indicators = Vec::new();
        let mut suspicious = false;

        // Check for suspicious paths
        let path_lower = path.to_lowercase();
        for suspicious_path in &self.suspicious_paths {
            if path_lower.contains(suspicious_path) {
                risk_score += 20;
                threat_indicators.push(format!("suspicious_path:{}", suspicious_path));
                suspicious = true;
            }
        }

        // Check for suspicious file extensions
        if path_lower.ends_with(".exe") || path_lower.ends_with(".bat") || path_lower.ends_with(".scr") {
            if path_lower.contains("/tmp/") || path_lower.contains("/var/tmp/") {
                risk_score += 40;
                threat_indicators.push("executable_in_temp".to_string());
                suspicious = true;
            }
        }

        SecurityMetadata {
            yara_match: false,
            yara_matches: vec![],
            risk_score: risk_score.min(100),
            threat_indicators,
            suspicious,
        }
    }

    pub fn analyze_network(&self, dest_ip: &str, dest_port: i32, protocol: &str) -> SecurityMetadata {
        let mut risk_score = 0;
        let mut threat_indicators = Vec::new();
        let mut suspicious = false;

        // Check for suspicious ports
        if self.suspicious_ports.contains(&dest_port) {
            risk_score += 30;
            threat_indicators.push(format!("suspicious_port:{}", dest_port));
            suspicious = true;
        }

        // Check for suspicious IPs (would be populated from threat intel in production)
        if self.suspicious_ips.contains(dest_ip) {
            risk_score += 50;
            threat_indicators.push(format!("suspicious_ip:{}", dest_ip));
            suspicious = true;
        }

        // Non-standard protocols
        if protocol != "tcp" && protocol != "udp" {
            risk_score += 10;
        }

        SecurityMetadata {
            yara_match: false,
            yara_matches: vec![],
            risk_score: risk_score.min(100),
            threat_indicators,
            suspicious,
        }
    }
}

