//! AIS Operational RICE & Cascade Compliance Engine (Wave-77)
//!
//! Strictly entity-agnostic operational prioritization, sequential stage gating,
//! watermark quiescence, and enclave isolation verification for autonomous ops loops.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnclaveKind {
    AlwaysOn,
    ColdSatellite,
    ServerHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpsDomain {
    SecurityIncident,
    InboundSla,
    ServerPressure,
    LeadFunnel,
    ContentCascade,
    CrmHygiene,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CascadeStage {
    Stage0Gate = 0,
    Stage1Enrich = 1,
    Stage2Osint = 2,
    Stage3ActionHitl = 3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsWorkCandidate {
    pub candidate_id: String,
    pub enclave_id: String,
    pub domain: OpsDomain,
    pub stage: CascadeStage,
    pub origin_weight: f32,
    pub icp_impact: f32,
    pub corroboration_confidence: f32,
    pub stage_effort_hours: f32,
    #[serde(default)]
    pub already_terminal: bool,
    #[serde(default)]
    pub stage0_passed: bool,
    #[serde(default)]
    pub stage1_passed: bool,
    #[serde(default)]
    pub upstream_cascade_slug: Option<String>,
    #[serde(default)]
    pub sla_age_secs: u64,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveOpsInput {
    pub enclave_id: String,
    pub enclave_kind: EnclaveKind,
    #[serde(default)]
    pub watermark_sha256: String,
    #[serde(default)]
    pub prev_watermark_sha256: Option<String>,
    #[serde(default)]
    pub upstream_cascade_slugs: BTreeSet<String>,
    #[serde(default)]
    pub candidates: Vec<OpsWorkCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationalRiceScore {
    pub reach: f32,
    pub impact: f32,
    pub confidence: f32,
    pub effort_hours: f32,
    pub urgency_bonus: f32,
    pub rice_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedOpsItem {
    pub candidate_id: String,
    pub enclave_id: String,
    pub domain: OpsDomain,
    pub stage: CascadeStage,
    pub rice: OperationalRiceScore,
    pub cascade_compliant: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsComplianceViolation {
    pub candidate_id: String,
    pub code: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveOpsBacklogReport {
    pub enclave_id: String,
    pub status: String,
    pub wake_satellite: bool,
    pub skipped_terminal_count: usize,
    pub rejected_cross_enclave_count: usize,
    pub stage_gated_count: usize,
    pub admitted_items: Vec<RankedOpsItem>,
    pub violations: Vec<OpsComplianceViolation>,
}

#[must_use]
pub fn compute_operational_rice(c: &OpsWorkCandidate) -> OperationalRiceScore {
    let sla_boost = match c.domain {
        OpsDomain::SecurityIncident | OpsDomain::InboundSla | OpsDomain::ServerPressure => {
            ((c.sla_age_secs as f32) / 3600.0).clamp(0.0, 1.5)
        }
        _ => 0.0,
    };
    let reach = (c.origin_weight.max(0.25) * (1.0 + sla_boost)).clamp(0.25, 4.0);
    let impact = c.icp_impact.clamp(0.1, 3.0);
    let confidence = c.corroboration_confidence.clamp(0.1, 1.0);
    let effort_hours = c.stage_effort_hours.max(0.25);
    let urgency_bonus = match c.domain {
        OpsDomain::SecurityIncident => 50.0,
        OpsDomain::InboundSla => 35.0,
        OpsDomain::ServerPressure => 30.0,
        OpsDomain::LeadFunnel => 10.0,
        OpsDomain::ContentCascade => 5.0,
        OpsDomain::CrmHygiene => 0.0,
    };
    let rice_score = ((reach * impact * confidence) / effort_hours) * 20.0 + urgency_bonus;
    OperationalRiceScore {
        reach,
        impact,
        confidence,
        effort_hours,
        urgency_bonus,
        rice_score,
    }
}
pub fn verify_cascade_stage_transition(
    c: &OpsWorkCandidate,
    upstream_cascade_slugs: &BTreeSet<String>,
) -> Result<(), (&'static str, String)> {
    match c.stage {
        CascadeStage::Stage0Gate => Ok(()),
        CascadeStage::Stage1Enrich => {
            if c.stage0_passed {
                Ok(())
            } else {
                Err((
                    "CASCADE_STAGE0_GATE_REQUIRED",
                    "cannot run Stage 1 enrichment before Stage 0 firewall pass".into(),
                ))
            }
        }
        CascadeStage::Stage2Osint => {
            if !c.stage0_passed || !c.stage1_passed {
                Err((
                    "CASCADE_STAGE1_REQUIRED",
                    "cannot fan out to Stage 2 OSINT before Stage 0 & Stage 1 pass".into(),
                ))
            } else if c.icp_impact < 0.8 || c.corroboration_confidence < 0.55 {
                Err((
                    "OPS_RICE_STAGE2_THRESHOLD_NOT_MET",
                    format!(
                        "OSINT gated: impact={:.2} (<0.80) or conf={:.2} (<0.55)",
                        c.icp_impact, c.corroboration_confidence
                    ),
                ))
            } else {
                Ok(())
            }
        }
        CascadeStage::Stage3ActionHitl => {
            if !c.stage0_passed || !c.stage1_passed {
                return Err((
                    "CASCADE_STAGE1_REQUIRED",
                    "cannot stage Stage 3 HITL/action before Stage 0 & Stage 1 pass".into(),
                ));
            }
            if let Some(ref slug) = c.upstream_cascade_slug {
                if !upstream_cascade_slugs.contains(slug) {
                    return Err((
                        "ENTITY_CASCADE_UPSTREAM_UNPUBLISHED",
                        format!("upstream cascade slug '{slug}' not yet published"),
                    ));
                }
            }
            Ok(())
        }
    }
}

#[must_use]
pub fn evaluate_enclave_ops_backlog(
    input: &EnclaveOpsInput,
    limit: usize,
) -> EnclaveOpsBacklogReport {
    let mut skipped_terminal_count = 0usize;
    let mut rejected_cross_enclave_count = 0usize;
    let mut stage_gated_count = 0usize;
    let mut violations = Vec::new();
    let mut ranked = Vec::new();

    for c in &input.candidates {
        if c.enclave_id != input.enclave_id {
            rejected_cross_enclave_count += 1;
            violations.push(OpsComplianceViolation {
                candidate_id: c.candidate_id.clone(),
                code: "ENCLAVE_ISOLATION_VIOLATION".into(),
                reason: format!(
                    "candidate enclave '{}' does not match target enclave '{}'",
                    c.enclave_id, input.enclave_id
                ),
            });
            continue;
        }
        if c.already_terminal {
            skipped_terminal_count += 1;
            continue;
        }
        if let Err((code, reason)) =
            verify_cascade_stage_transition(c, &input.upstream_cascade_slugs)
        {
            stage_gated_count += 1;
            violations.push(OpsComplianceViolation {
                candidate_id: c.candidate_id.clone(),
                code: code.into(),
                reason,
            });
            continue;
        }
        ranked.push(RankedOpsItem {
            candidate_id: c.candidate_id.clone(),
            enclave_id: c.enclave_id.clone(),
            domain: c.domain,
            stage: c.stage,
            rice: compute_operational_rice(c),
            cascade_compliant: true,
            summary: c.summary.clone(),
        });
    }

    ranked.sort_by(|a, b| {
        b.rice
            .rice_score
            .total_cmp(&a.rice.rice_score)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });
    if limit > 0 && ranked.len() > limit {
        ranked.truncate(limit);
    }

    let watermark_unchanged = !input.watermark_sha256.is_empty()
        && input.prev_watermark_sha256.as_deref() == Some(input.watermark_sha256.as_str());
    let has_urgent_non_crm = ranked.iter().any(|r| {
        matches!(
            r.domain,
            OpsDomain::SecurityIncident | OpsDomain::InboundSla | OpsDomain::ServerPressure
        )
    });

    if watermark_unchanged && !has_urgent_non_crm && ranked.is_empty() {
        return EnclaveOpsBacklogReport {
            enclave_id: input.enclave_id.clone(),
            status: "NOOP_CLEAN_ENCLAVE_BACKLOG".into(),
            wake_satellite: false,
            skipped_terminal_count,
            rejected_cross_enclave_count,
            stage_gated_count,
            admitted_items: Vec::new(),
            violations,
        };
    }

    let wake_satellite = match input.enclave_kind {
        EnclaveKind::AlwaysOn | EnclaveKind::ServerHost => !ranked.is_empty(),
        EnclaveKind::ColdSatellite => {
            !ranked.is_empty() && (!watermark_unchanged || has_urgent_non_crm)
        }
    };
    let status = if ranked.is_empty() {
        "NOOP_CLEAN_ENCLAVE_BACKLOG".to_string()
    } else {
        "ACTIVE_RICE_QUEUE".to_string()
    };

    EnclaveOpsBacklogReport {
        enclave_id: input.enclave_id.clone(),
        status,
        wake_satellite,
        skipped_terminal_count,
        rejected_cross_enclave_count,
        stage_gated_count,
        admitted_items: ranked,
        violations,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cand(
        id: &str,
        enclave: &str,
        domain: OpsDomain,
        stage: CascadeStage,
    ) -> OpsWorkCandidate {
        OpsWorkCandidate {
            candidate_id: id.into(),
            enclave_id: enclave.into(),
            domain,
            stage,
            origin_weight: 1.2,
            icp_impact: 1.5,
            corroboration_confidence: 0.8,
            stage_effort_hours: 1.0,
            already_terminal: false,
            stage0_passed: true,
            stage1_passed: true,
            upstream_cascade_slug: None,
            sla_age_secs: 0,
            summary: format!("task {id}"),
        }
    }

    #[test]
    fn enclave_isolation_and_terminal_skip_and_quiescence() {
        let mut c1 = mk_cand(
            "sla-1",
            "enclave-a",
            OpsDomain::InboundSla,
            CascadeStage::Stage3ActionHitl,
        );
        c1.sla_age_secs = 7200;
        let c2 = mk_cand(
            "lead-1",
            "enclave-a",
            OpsDomain::LeadFunnel,
            CascadeStage::Stage2Osint,
        );
        let mut term = mk_cand(
            "old-1",
            "enclave-a",
            OpsDomain::CrmHygiene,
            CascadeStage::Stage0Gate,
        );
        term.already_terminal = true;
        let foreign = mk_cand(
            "alien-1",
            "enclave-b",
            OpsDomain::LeadFunnel,
            CascadeStage::Stage1Enrich,
        );
        let mut low_osint = mk_cand(
            "low-1",
            "enclave-a",
            OpsDomain::LeadFunnel,
            CascadeStage::Stage2Osint,
        );
        low_osint.icp_impact = 0.4;

        let input = EnclaveOpsInput {
            enclave_id: "enclave-a".into(),
            enclave_kind: EnclaveKind::AlwaysOn,
            watermark_sha256: "wm2".into(),
            prev_watermark_sha256: Some("wm1".into()),
            upstream_cascade_slugs: BTreeSet::new(),
            candidates: vec![c2, c1, term, foreign, low_osint],
        };
        let rep = evaluate_enclave_ops_backlog(&input, 10);
        assert_eq!(rep.status, "ACTIVE_RICE_QUEUE");
        assert!(rep.wake_satellite);
        assert_eq!(rep.skipped_terminal_count, 1);
        assert_eq!(rep.rejected_cross_enclave_count, 1);
        assert_eq!(rep.stage_gated_count, 1);
        assert_eq!(rep.admitted_items.len(), 2);
        assert_eq!(rep.admitted_items[0].candidate_id, "sla-1");
        assert_eq!(rep.admitted_items[1].candidate_id, "lead-1");

        let cold_idle = EnclaveOpsInput {
            enclave_id: "enclave-cold".into(),
            enclave_kind: EnclaveKind::ColdSatellite,
            watermark_sha256: "same".into(),
            prev_watermark_sha256: Some("same".into()),
            upstream_cascade_slugs: BTreeSet::new(),
            candidates: vec![],
        };
        let cold_rep = evaluate_enclave_ops_backlog(&cold_idle, 10);
        assert_eq!(cold_rep.status, "NOOP_CLEAN_ENCLAVE_BACKLOG");
        assert!(!cold_rep.wake_satellite);
    }

    #[test]
    fn operational_rice_is_monotone_in_impact_and_inverse_effort() {
        let low_imp = mk_cand("a", "e", OpsDomain::LeadFunnel, CascadeStage::Stage1Enrich);
        let mut high_imp = low_imp.clone();
        high_imp.icp_impact = 2.4;
        assert!(
            compute_operational_rice(&high_imp).rice_score
                > compute_operational_rice(&low_imp).rice_score
        );
        let mut high_eff = low_imp.clone();
        high_eff.stage_effort_hours = 4.0;
        assert!(
            compute_operational_rice(&low_imp).rice_score
                > compute_operational_rice(&high_eff).rice_score
        );
    }
}
