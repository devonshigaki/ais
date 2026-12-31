use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_2hop_helpers, make_finding,
    parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w21_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_w21(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_w21(ctx, ctx.raw, findings);
    } else if ctx.norm.ends_with("workloads.toml") {
        check_workloads_toml_w21(ctx, ctx.raw, findings);
    }
}

fn check_rust_w21(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(".truncate(true)") && prod.contains(".tmp") {
        findings.push(make_finding(
            "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
            Severity::High,
            "Atomic config writes must use timers::atomic_write_file (create_new + 0600 + dir fsync) instead of .truncate(true) on fixed .tmp paths",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "decode_base64") {
        if span.contains("compact") && !span.contains("Zeroizing") {
            findings.push(make_finding(
                "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
                Severity::High,
                "decode_base64 whitespace compaction must wrap intermediate String inside zeroize::Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("struct WorkloadsConfig")
        && (!prod.contains("\"nomt-sidecar\"")
            || !prod.contains("\"freshcredit-blockchain-explorer\"")
            || prod.contains("\"freshcredit-sign-org\", 1")
            || prod.contains("\"freshcredit-sign-xyz\", 1")
            || prod.contains("\"tism-sign\", 1"))
    {
        findings.push(make_finding(
            "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
            Severity::High,
            "WorkloadsConfig::default() must keep Sablier satellites at replicas=0 and fence nomt-sidecar + freshcredit-blockchain-explorer",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "apply_k8s_write_fence") {
        if span.contains("--timeout=60s") && !span.contains("run_k3s_checked_with_timeout") {
            findings.push(make_finding(
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
                Severity::High,
                "apply_k8s_write_fence unfence rollout status (--timeout=60s) must use run_k3s_checked_with_timeout(\"65\", ...) instead of 4s timeout",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    check_ai_gsd_w21(ctx, prod, findings);
}

fn check_ai_gsd_w21(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "run_log_novelty") {
        if span.contains("record_finding(")
            && !span.contains("sanitize_novel_log_finding")
            && !span.contains("[\"novel\"]")
        {
            findings.push(make_finding(
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001",
                Severity::High,
                "run_log_novelty must gate record_finding on ans[\"novel\"] == true and redact destructive commands via sanitize_novel_log_finding",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans_with_2hop_helpers(prod, None, "export_ai_prom_and_state")
    {
        if span.contains("shigaki_ai_findings_total") && !span.contains("verified=1") {
            findings.push(make_finding(
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001",
                Severity::High,
                "shigaki_ai_findings_total must filter `SELECT count(*) ... FROM admin_findings WHERE verified=1`",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_host_hygiene") {
        if span.contains("record_finding(")
            && !span.contains("DELETE FROM admin_findings WHERE kind='host_hygiene'")
        {
            findings.push(make_finding(
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001",
                Severity::Medium,
                "run_host_hygiene must clear resolved `kind='host_hygiene'` rows when items are empty",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
fn check_workloads_toml_w21(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("nomt-sidecar") || !raw.contains("freshcredit-blockchain-explorer") {
        findings.push(make_finding(
            "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
            Severity::High,
            "workloads.toml must fence nomt-sidecar and freshcredit-blockchain-explorer during split-brain",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_yaml_w21(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("entity-quota") && !raw.contains("sovereign-netpol-union-policy") {
        return;
    }
    for doc in parse_yaml_docs(raw) {
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        let ns = doc
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        if kind == "ResourceQuota"
            && name == "entity-quota"
            && matches!(
                ns,
                "zaplit" | "freshcredit-org" | "freshcredit-xyz" | "personal-tism"
            )
        {
            let cpu = doc
                .get("spec")
                .and_then(|s| s.get("hard"))
                .and_then(|h| h.get("limits.cpu"))
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let mem = doc
                .get("spec")
                .and_then(|s| s.get("hard"))
                .and_then(|h| h.get("limits.memory"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if cpu < 16 || mem == "10Gi" {
                findings.push(make_finding(
                    "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
                    Severity::High,
                    format!("Entity ResourceQuota {ns}/{name} must set limits.cpu >= 16 and limits.memory >= 12Gi to fit RollingUpdate maxSurge while Sablier satellites are awake"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if kind == "ValidatingAdmissionPolicy" && name == "sovereign-netpol-union-policy" {
            let joined = doc
                .get("spec")
                .and_then(|s| s.get("validations"))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.get("expression").and_then(|e| e.as_str()))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            if !joined.contains("192.168.0.3/32")
                || !joined.contains("allow-cloudflared-traefik-egress")
                || !joined.contains("p.port == 22")
            {
                findings.push(make_finding(
                    "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001",
                    Severity::High,
                    "sovereign-netpol-union-policy must confine 192.168.0.3/32 port 22 egress strictly to sovereign-system/allow-cloudflared-traefik-egress and block DELETE on host-egress policies",
                    ctx.file.to_path_buf(),
                    1,
                ));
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
    fn srv_w21_catches_quota_surge_host_ssh_vap_truncate_tmp_and_ai_gsd_honesty() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_q = RoundScanCtx::new(
            Path::new("relocated/w21_ns.yaml"),
            "relocated/w21_ns.yaml",
            "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: entity-quota\n  namespace: freshcredit-xyz\nspec:\n  hard:\n    limits.cpu: \"12\"\n    limits.memory: 10Gi\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_srv_w21_rules(&bad_q, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001"));

        let bad_vap = RoundScanCtx::new(
            Path::new("relocated/w21_adm.yaml"),
            "relocated/w21_adm.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-netpol-union-policy\nspec:\n  validations:\n    - expression: \"request.operation != 'DELETE' || !(oldObject.metadata.name in ['protect-vault'])\"\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_srv_w21_rules(&bad_vap, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001"));

        let bad_tmp = RoundScanCtx::new(
            Path::new("relocated/w21_flip.rs"),
            "relocated/w21_flip.rs",
            "fn lock() { let tmp = \"/etc/x.tmp\"; let _ = OpenOptions::new().write(true).truncate(true).open(tmp); }\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_srv_w21_rules(&bad_tmp, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001"));

        let bad_gsd = RoundScanCtx::new(
            Path::new("relocated/w21_gsd.rs"),
            "relocated/w21_gsd.rs",
            "fn export_ai_prom_and_state() { let _ = \"shigaki_ai_findings_total\"; let _ = sqlite_exec(\"SELECT count(*) FROM admin_findings;\"); }\n",
            &srv,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_srv_w21_rules(&bad_gsd, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001"));
    }
}
