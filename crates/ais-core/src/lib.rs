//! Autonomous Iteration System (AIS) Core Engine
//!
//! Agnostic, modular, AST-aware architecture and code quality framework:
//! - Finding & Severity primitives
//! - Risk and RICE scoring engine
//! - Quality metrics (CCN, Maintainability Index, LOC)
//! - Content-hash incremental scanning cache
//! - Universal Baseline Ratchet
//! - Meta-audit, anti-thrashing, and disconnected rule detection
//! - Multi-model complexity routing & attribution watermarking
//! - Universal language AST abstractions
// POT-010: AIS Core library internal documentation
#![allow(missing_docs)]

pub mod ast;
pub mod ast_queries;
pub mod ast_queries_script_json;
pub mod cohesion;
pub mod consensus;
pub mod coupling;
pub mod flame_profile;
pub mod hotspots;
pub use flame_profile::*;
pub mod layout;
pub mod rust_health;
pub use cohesion::*;
pub use consensus::*;

pub mod test_gaps;
pub use test_gaps::*;

pub use coupling::*;
pub use hotspots::*;
pub use rust_health::*;

pub mod allure;
pub use allure::*;
pub mod attribution;
pub use attribution::*;
pub mod autoresearch_holdout;
pub use autoresearch_holdout::*;
pub mod autoresearch_scanner;
pub use autoresearch_scanner::*;
pub mod boundary_rules;
pub use boundary_rules::*;

pub const AIS_SOURCE_MERKLE_HEX: &str = env!("AIS_SOURCE_MERKLE_HEX");
pub mod discovery;
pub use discovery::*;
pub mod coverage_bleed;
pub use coverage_bleed::*;
pub mod doctor;
pub use doctor::*;
pub mod entity_isolation;
pub use entity_isolation::*;

pub mod cache;
pub mod disk_healer;
pub mod hw_sense;
pub mod hw_twin;
pub use hw_sense::*;
pub mod ontology;
pub use ontology::*;
pub mod ops_governance;
pub use ops_governance::*;
pub mod pallets;
pub mod scope;
pub use disk_healer::*;
pub use pallets::*;
pub use scope::*;

pub mod churn;
pub mod dedup;
pub mod lens;
pub mod workspace_graph;
pub use lens::*;
pub use workspace_graph::*;
pub mod findings;
pub mod graph;
pub mod healer;
pub mod merit;
pub mod meta;
pub mod metrics;
pub mod mutation;
pub mod opportunities;
pub use opportunities::*;

pub mod posture;
pub mod provenance;
pub use provenance::*;
pub mod ratchet;
pub mod reconciler;
pub mod risk;
pub mod rule_triage;
pub use rule_triage::*;
pub mod singleton;
pub mod structure;
pub mod tech_stack;
pub mod ui_closure;
pub use singleton::*;
pub use structure::*;
pub use tech_stack::*;
pub use ui_closure::*;

pub use posture::*;

pub mod router;
pub use reconciler::*;

pub mod telemetry;
pub use merit::*;

pub use ast::*;
pub use ast_queries::*;
pub use cache::*;
pub use churn::*;
pub use dedup::*;
pub use findings::*;
pub use graph::*;
pub use healer::*;
pub use meta::*;
pub use metrics::*;
pub use mutation::*;
pub use ratchet::*;
pub use risk::*;

pub use telemetry::*;

pub use router::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_core_risk_routing_and_cfg_test_stripping_invariants() {
        let f_crit = Finding::new(
            "CRYPTO-001",
            Severity::Critical,
            "Critical crypto flaw",
            std::path::PathBuf::from("crates/security/mod.rs"),
            42,
        );
        let f_low = Finding::new(
            "STYLE-001",
            Severity::Low,
            "Minor style issue",
            std::path::PathBuf::from("examples/demo.rs"),
            7,
        );
        let risk_crit = evaluate_risk(&f_crit);
        let risk_low = evaluate_risk(&f_low);
        assert!(risk_crit.contextual_risk_score > risk_low.contextual_risk_score);
        assert!(risk_crit.rice.rice_score > 0.0);

        let (model_high, _) = route_model("GOF-001", 16, 85.0);
        let (model_low, _) = route_model("DOC-001", 1, 99.0);
        assert_eq!(model_high, "gemini-4-carbon");
        assert!(!model_low.is_empty());

        let code_fixture =
            "pub fn prod() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    unsafe { }\n}\n";
        let stripped = strip_cfg_test_blocks(code_fixture);
        assert!(stripped.contains("pub fn prod()"));
        assert!(!stripped.contains("unsafe"));
    }
}
