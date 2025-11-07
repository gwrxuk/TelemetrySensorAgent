use anyhow::Result;
use crate::service::telemetry::YaraMatch as ProtoYaraMatch;

#[cfg(feature = "yara")]
pub struct YaraScanner {
    rules: std::sync::Arc<yara::Rules>,
}

#[cfg(not(feature = "yara"))]
pub struct YaraScanner {
    _phantom: std::marker::PhantomData<()>,
}

impl YaraScanner {
    pub fn new(_rules_path: Option<&str>) -> Result<Self> {
        #[cfg(feature = "yara")]
        {
            let mut compiler = yara::Compiler::new()?;
            
            // Load rules from directory if provided
            if let Some(path) = _rules_path {
                if Path::new(path).exists() {
                    Self::load_rules_from_path(&mut compiler, path)?;
                }
            }

            let rules = compiler.compile_rules()?;
            
            Ok(Self {
                rules: std::sync::Arc::new(rules),
            })
        }
        
        #[cfg(not(feature = "yara"))]
        {
            tracing::warn!("YARA support not compiled in. Install libyara and build with --features yara");
            Ok(Self {
                _phantom: std::marker::PhantomData,
            })
        }
    }

    #[cfg(feature = "yara")]
    fn load_rules_from_path(compiler: &mut yara::Compiler, path: &str) -> Result<()> {
        use std::fs;
        use std::path::Path;
        
        if Path::new(path).is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("yar") {
                    if let Err(e) = compiler.add_rules_file(&path) {
                        tracing::warn!("Failed to load YARA rule {}: {}", path.display(), e);
                    }
                }
            }
        } else if path.ends_with(".yar") {
            compiler.add_rules_file(path)?;
        }
        
        Ok(())
    }

    pub fn scan_file(&self, _file_path: &str) -> Result<Vec<ProtoYaraMatch>> {
        #[cfg(feature = "yara")]
        {
            let matches = self.rules.scan_file(_file_path, 10)?;
            Ok(self.convert_matches(matches))
        }
        
        #[cfg(not(feature = "yara"))]
        {
            Ok(vec![])
        }
    }

    pub fn scan_process(&self, _pid: i32) -> Result<Vec<ProtoYaraMatch>> {
        // Note: yara-rs may not have process scanning on all platforms
        // This is a placeholder - actual implementation would use platform-specific APIs
        // For production, would read process memory and scan with scan_mem
        Ok(vec![])
    }

    pub fn scan_memory(&self, buffer: &[u8]) -> Result<Vec<ProtoYaraMatch>> {
        #[cfg(feature = "yara")]
        {
            let matches = self.rules.scan_mem(buffer, 10)?;
            Ok(self.convert_matches(matches))
        }
        
        #[cfg(not(feature = "yara"))]
        {
            let _ = buffer;
            Ok(vec![])
        }
    }

    #[cfg(feature = "yara")]
    fn convert_matches(&self, matches: Vec<yara::Match>) -> Vec<ProtoYaraMatch> {
        matches
            .into_iter()
            .map(|m| ProtoYaraMatch {
                rule_name: m.rule,
                namespace: String::new(),
                tags: vec![],
                matched_strings: m.strings.iter().map(|s| s.identifier.clone()).collect(),
            })
            .collect()
    }
}

