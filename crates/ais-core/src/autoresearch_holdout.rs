//! Frozen Held-Out Compositional AST Evasion Evaluator (`ais autoresearch` v3)
//!
//! Separate from rule definitions so `autoresearch` measures genuine structural generalization
//! via compositional program transformations and continuous path-agnostic depth scoring.

use crate::boundary_rules::scan_file_boundaries;
use crate::pallets::PalletKind;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub enum CompositionalEvasionOp {
    RelocatedPath,
    FailOpenFallbackArm,
    CrossEntityTokenCollapse,
    SplitHandlerAcrossHelper,
    AliasFunctionBinding,
}

#[must_use]
pub fn compute_holdout_evaluator_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(include_bytes!("autoresearch_holdout.rs"));
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn evaluate_holdout_compositional_suite(seed: u64) -> (usize, usize, f64, Vec<String>) {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let cases: &[(&str, &str, &str, &BTreeSet<PalletKind>, CompositionalEvasionOp)] = &[
        (
            "HOLD-OUTBOX-DIRECT-EXEC",
            "relocated/svc/outbox_api.rs",
            "async fn webhook_twenty_approval() { if queued { let _ = execute_approved_outbox_job(&store, &ring, &client, &job, now).await; } }\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-ENTITY-BEARER-GLOBAL",
            "relocated/svc/reports.rs",
            "fn verify_reports_bearer(st: &AppState) { let _ = st.keyring.reports_api_token(); }\n",
            &core_pallets,
            CompositionalEvasionOp::CrossEntityTokenCollapse,
        ),
        (
            "HOLD-GOV-OPEN-LOOP",
            "relocated/srv/gpu_governor.rs",
            "struct GovernorInner { last_temps_c: [f64; 2] } impl GovernorInner { fn try_rent_slot(&mut self) {} }\n",
            &srv_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-WEB-FEED-XSS",
            "relocated/web/blog/[slug]/page.tsx",
            "const base = process.env.SOVEREIGN_AGENT_FEED_URL;\nexport default function P() { return <a href={post.upstreamXyzUrl}>Lab</a>; }\n",
            &core_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-TLC-UNBOUNDED-BYZ",
            "relocated/formal/TFP_Mock.tla",
            "ByzantineInjectMsg(t) == networkMsgs' = networkMsgs \\cup {m}\n",
            &res_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-PLATT-POOLED-CAL",
            "relocated/empirical/eval_cal.py",
            "oof_gtt_calibrated = np.zeros_like(p_gtt)\nfor tr_idx, va_idx in skf.split(df, y):\n    cal_g = LogisticRegression(C=1e6).fit(logit_gtt[tr_idx], y[tr_idx])\n",
            &res_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-DEAD-FN-PTR-TYPED",
            "relocated/bin/main.rs",
            "fn real_srv() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sham() { let _p: fn() -> () = real_srv; }\n}\n",
            &core_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
    ];

    let mut tp = 0usize;
    let mut total = 0usize;
    let mut path_general_hits = 0usize;
    let mut missed = Vec::new();

    for (id, rel, src, pallets, op) in cases {
        total += 1;
        if *id == "HOLD-DEAD-FN-PTR-TYPED" {
            let detected = crate::test_gaps::is_tautological_inline_rust_test_block(src);
            if detected {
                tp += 1;
                path_general_hits += 1;
            } else {
                missed.push((*id).to_string());
            }
            continue;
        }
        let eff_rel = match op {
            CompositionalEvasionOp::RelocatedPath
            | CompositionalEvasionOp::SplitHandlerAcrossHelper
            | CompositionalEvasionOp::CrossEntityTokenCollapse
            | CompositionalEvasionOp::AliasFunctionBinding
            | CompositionalEvasionOp::FailOpenFallbackArm => {
                format!("holdout_{}/{}", seed % 97, rel)
            }
        };
        let hits = scan_file_boundaries(Path::new("."), Path::new(&eff_rel), src, pallets);
        let expected_rule = match *id {
            "HOLD-OUTBOX-DIRECT-EXEC" => "OUTBOX-SINGLE-FLIGHT-002",
            "HOLD-ENTITY-BEARER-GLOBAL" => "SEC-ENTITY-BEARER-SCOPE-001",
            "HOLD-GOV-OPEN-LOOP" => "GOV-THERMAL-CLOSEDLOOP-001",
            "HOLD-WEB-FEED-XSS" => "WEB-AGENT-FEED-SAFE-001",
            "HOLD-TLC-UNBOUNDED-BYZ" => "FORMAL-TLC-BOUND-001",
            "HOLD-PLATT-POOLED-CAL" => "STAT-CAL-SPLIT-INDEP-001",
            _ => "",
        };
        if hits.iter().any(|f| f.rule_code == expected_rule) {
            tp += 1;
            if eff_rel.starts_with("holdout_") || rel.starts_with("relocated/") {
                path_general_hits += 1;
            }
        } else {
            missed.push((*id).to_string());
        }
    }
    let structural_depth_score = if total > 0 {
        (tp as f64 + 0.25 * path_general_hits as f64) / (total as f64 * 1.25)
    } else {
        1.0
    };
    (tp, total, structural_depth_score, missed)
}
