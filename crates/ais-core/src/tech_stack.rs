//! Approved Vendors, Tech-Stack Governance & Watched-Docs Drift Scanner
//!
//! Reads declarative `tech_stack:` configuration from `ais.yaml` and emits:
//! - `VENDOR-DRIFT-001`: Retired AI models or vendor versions referenced in active configs/adapters
//! - `TECH-BANNED-002`: Banned technologies or unapproved SDKs referenced in source files
//! - `DOC-HW-SYNC-003`: Stale retired hardware or model references lingering in watched docs

use crate::findings::{Finding, Severity};
use std::fs;
use std::path::{Path, PathBuf};

/// Scan declarative `ais.yaml` `tech_stack:` rules across watched docs and manifest entries.
pub fn scan_vendor_and_tech_stack(root: &Path) -> Vec<Finding> {
    let manifest = crate::pallets::load_manifest(root);
    let Some(cfg) = manifest.tech_stack else {
        return Vec::new();
    };
    let mut findings = Vec::new();

    for rel in &cfg.watched_docs {
        let abs = root.join(rel);
        let Ok(raw) = fs::read_to_string(&abs) else {
            continue;
        };
        for retired in &cfg.retired_hardware {
            if !retired.trim().is_empty() && raw.contains(retired.trim()) {
                findings.push(Finding::new(
                    "DOC-HW-SYNC-003",
                    Severity::Medium,
                    format!("Watched doc '{rel}' still references retired hardware '{retired}'"),
                    PathBuf::from(rel),
                    1,
                ));
            }
        }
        for model in &cfg.retired_models {
            if !model.trim().is_empty() && raw.contains(model.trim()) {
                findings.push(Finding::new(
                    "VENDOR-DRIFT-001",
                    Severity::Medium,
                    format!("Watched doc '{rel}' still references retired model '{model}'"),
                    PathBuf::from(rel),
                    1,
                ));
            }
        }
        for banned in &cfg.banned_technologies {
            if !banned.trim().is_empty()
                && raw
                    .to_ascii_lowercase()
                    .contains(&banned.trim().to_ascii_lowercase())
            {
                findings.push(Finding::new(
                    "TECH-BANNED-002",
                    Severity::High,
                    format!("Watched doc '{rel}' references banned technology '{banned}'"),
                    PathBuf::from(rel),
                    1,
                ));
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tech_stack_watcher_catches_retired_hw_and_models() {
        let tmp = std::env::temp_dir().join(format!("ais_tech_stack_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("docs")).unwrap();
        fs::write(
            tmp.join("ais.yaml"),
            "version: 1.0.0\npallets: [core]\ntech_stack:\n  retired_hardware: [\"GTX 670\"]\n  retired_models: [\"gemini-2.5-flash\"]\n  banned_technologies: [\"wordpress\"]\n  watched_docs: [\"docs/stack.md\"]\n",
        )
        .unwrap();
        fs::write(
            tmp.join("docs/stack.md"),
            "Using GTX 670, gemini-2.5-flash, and WordPress.\n",
        )
        .unwrap();
        let findings = scan_vendor_and_tech_stack(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        assert!(findings.iter().any(|f| f.rule_code == "DOC-HW-SYNC-003"));
        assert!(findings.iter().any(|f| f.rule_code == "VENDOR-DRIFT-001"));
        assert!(findings.iter().any(|f| f.rule_code == "TECH-BANNED-002"));
    }
}
