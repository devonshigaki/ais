use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round85_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        check_agents_rust_r85(ctx, prod, findings);
    }
    if is_srv {
        check_srv_rust_r85(ctx, prod, findings);
    }
}

fn check_agents_rust_r85(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct HeavyInferenceLease") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "chat_raw_openai_for") {
            let has_burst_model =
                fn_body.contains("resolve_burst_model") || fn_body.contains("payload[\"model\"]");
            let heavy_before_rent = fn_body
                .find("acquire_heavy_slot")
                .zip(fn_body.find("rent_with_retry"))
                .is_some_and(|(a, r)| a < r);
            if fn_body.contains("use_burst") && (!has_burst_model || !heavy_before_rent) {
                findings.push(make_finding(
                    "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
                    Severity::Critical,
                    "HeavyInferenceLease::chat_raw_openai_for must set payload[\"model\"] for llama-server router mode and acquire_heavy_slot before rent_with_retry",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "chat_json_schema_for") {
            if fn_body.contains("use_burst") && !fn_body.contains("resolve_burst_model") {
                findings.push(make_finding(
                    "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
                    Severity::Critical,
                    "HeavyInferenceLease::chat_json_schema_for must supply resolve_burst_model() when model is None and use_burst is true",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in
        extract_all_rust_fn_spans(prod, None, "build_grounded_tri_entity_campaign_with_notes")
    {
        let enforces_gina_firewall = fn_body
            .contains("sim.cascade_scope != \"lab_and_nonprofit_only\"")
            && !fn_body.contains("if false")
            && !fn_body.contains("if true");
        let generates_com_cascade = fn_body.contains("EntitySlug::FreshcreditCom")
            && fn_body.contains("com_draft.is_some()")
            && !fn_body.contains("let com_draft = None;");
        if !enforces_gina_firewall || !generates_com_cascade {
            findings.push(make_finding(
                "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
                Severity::Critical,
                "build_grounded_tri_entity_campaign_with_notes must cascade non-GINA studies (.xyz -> .org + .com with upstream_xyz_url) while keeping lab_and_nonprofit_only isolated",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "entity_social_platforms") {
        if !fn_body.contains("SocialPlatform::Linkedin")
            || !fn_body.contains("SocialPlatform::X")
            || !fn_body.contains("SocialPlatform::Bluesky")
            || !fn_body.contains("SocialPlatform::Reddit")
            || fn_body.contains("social_token(")
        {
            findings.push(make_finding(
                "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
                Severity::Critical,
                "entity_social_platforms must stage all 4 canonical review platforms (Linkedin, X, Bluesky, Reddit) symmetrically for .xyz/.org/.com CRM Kanban parity",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_srv_rust_r85(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "try_rent_slot") {
        if fn_body.contains("DrainAtSavepoint") && fn_body.contains("HeavyExclusive") {
            let p0_exempt = fn_body.contains("req.priority > 0")
                || fn_body.contains("priority > 0")
                || fn_body.contains("priority != 0");
            if !p0_exempt {
                findings.push(make_finding(
                    "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
                    Severity::High,
                    "try_rent_slot must exempt P0 (priority == 0) interactive HeavyExclusive chat from DrainAtSavepoint GPU thermal slew blocking",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round85_catches_missing_burst_model_p0_savepoint_block_and_xyz_in_com_crm() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad_inf = RoundScanCtx::new(
            Path::new("relocated/inf.rs"),
            "relocated/inf.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_raw_openai_for(&self, use_burst: bool) { let t = self.rent_with_retry().await; let _ = self.acquire_heavy_slot().await; } }\n",
            &ag,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round85_rules(&bad_inf, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "BURST-ROUTER-MODEL-NAME-REQUIRED-001"));

        let bad_gov = RoundScanCtx::new(
            Path::new("relocated/gov.rs"),
            "relocated/gov.rs",
            "fn try_rent_slot(&mut self) { if mode == GovernorMode::DrainAtSavepoint && (req.lane == SlotLane::HeavyExclusive || req.priority > 1) { return Err(x); } }\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round85_rules(&bad_gov, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001"));

        let bad_casc = RoundScanCtx::new(
            Path::new("relocated/casc.rs"),
            "relocated/casc.rs",
            "pub async fn build_grounded_tri_entity_campaign_with_notes() { let _ = sim.cascade_scope == \"lab_and_nonprofit_only\"; let com_draft = None; }\n",
            &ag,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round85_rules(&bad_casc, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001"));

        let bad_plat = RoundScanCtx::new(
            Path::new("relocated/plat.rs"),
            "relocated/plat.rs",
            "fn entity_social_platforms(keyring: &SingleEntityKeyring) -> Vec<SocialPlatform> { if keyring.social_token(\"LINKEDIN\").is_some() { return vec![SocialPlatform::Linkedin]; } vec![] }\n",
            &ag,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_round85_rules(&bad_plat, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001"));
    }
}
