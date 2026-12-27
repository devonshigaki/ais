use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w108_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if ctx.norm.ends_with("crates/shigaki-srv/src/dr/mod.rs")
            && prod.contains("fn sync_sd_rpo_vault")
            && (!prod.contains("--chmod=Dg-s,Du-s,Fg-s,Fu-s")
                || !prod.contains("run_rpo_mirror_rsync"))
        {
            findings.push(make_finding(
                "DR-RSYNC-SECCOMP-NO-SGID-001",
                Severity::High,
                "Off-RAID rsync mirror loops in dr/mod.rs must use run_rpo_mirror_rsync with --chmod=Dg-s,Du-s,Fg-s,Fu-s to avoid RestrictSUIDSGID=yes exit-23 skipped --delete GC",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if ctx.norm.ends_with("xtask/src/flame_stress.rs")
            && prod.contains("fn cmd_profile_flame")
            && (prod.contains("Command::new(\"cargo\")") || !prod.contains("[idle_sla_headroom]"))
        {
            findings.push(make_finding(
                "AIS-FLAME-SLA-HEADROOM-DENOMINATOR-001",
                Severity::Medium,
                "xtask/src/flame_stress.rs must measure in-process hot paths normalized with [idle_sla_headroom] rather than cargo test wall-clock times",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "prune_old_operational_logs") {
            if !span.contains("TransactionBehavior::Immediate") || !span.contains("7 * 86_400") {
                findings.push(make_finding(
                    "AGENT-CELL-IMMEDIATE-TX-RETENTION-PARITY-001",
                    Severity::Medium,
                    "prune_old_operational_logs must batch deletes inside TransactionBehavior::Immediate with canonical 7-day ai_trace_spans TTL",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
