use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round382_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let f = ctx.file.to_path_buf();
    let n = &ctx.norm;
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core)
        {
            if (n.ends_with("audit_logger/filters.rs") || n.contains("r382_fc/filters.rs"))
                && prod.contains("pub struct AccessTracker")
                && (prod.contains("accesses: RwLock<HashMap") || !prod.contains("access_shards:"))
            {
                findings.push(make_finding(
                    "AUDIT-LOGGER-SHARDED-LRU-ZERO-PUBLIC-CLONE-AND-ISO7812-TABLE-R382-FC-001",
                    Severity::High,
                    "AccessTracker must use 16-stripe StdMutex<LruCache> instead of global async RwLock<HashMap>",
                    f.clone(),
                    1,
                ));
            }
            if (n.ends_with("audit_logger/mod.rs") || n.contains("r382_fc/audit_mod.rs"))
                && prod.contains("pub async fn audit_logger_middleware")
            {
                let skip_pos = prod.find("should_skip_audit");
                let clone_pos = prod.find("request.headers().clone()");
                if matches!((skip_pos, clone_pos), (Some(s), Some(c)) if c < s) {
                    findings.push(make_finding(
                        "AUDIT-LOGGER-SHARDED-LRU-ZERO-PUBLIC-CLONE-AND-ISO7812-TABLE-R382-FC-001",
                        Severity::High,
                        "audit_logger_middleware must skip public/ignored routes before cloning HeaderMap",
                        f.clone(),
                        1,
                    ));
                }
            }
        }
        if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
            if (n.ends_with("agent-loop/src/converge.rs") || n.contains("w158/converge.rs"))
                && prod.contains("fn auto_converge_single_repo")
                && (!prod.contains("recover_wedged_base_repo")
                    || !prod.contains("verify_converged_repo_build_range"))
            {
                findings.push(make_finding(
                    "AUTOCODE-DETACHED-CONVERGE-WORKTREE-AND-NO-EMPTY-EXPORT-W158-001",
                    Severity::Critical,
                    "converge.rs must self-heal wedged w99-auto-* repos and use detached speculative batch checks",
                    f.clone(),
                    1,
                ));
            }
            if (n.ends_with("agent-loop/src/autocode.rs") || n.contains("w158/autocode.rs"))
                && prod.contains("fn resolve_task_from_ais_backlog")
                && !prod.contains("collect_pending_local_ref_claims")
            {
                findings.push(make_finding(
                    "AUTOCODE-LOCAL-REF-DEDUP-CRATE-DIVERSITY-AND-15M-SUPERVISOR-W158-003",
                    Severity::High,
                    "autocode.rs must deduplicate backlog items against pending local refs/heads/autocode/* branches",
                    f.clone(),
                    1,
                ));
            }
        }
        if (ctx.pallets.contains(&PalletKind::SovereignSrv)
            || ctx.pallets.contains(&PalletKind::Core))
            && (n.ends_with("shigaki-srv/src/daemon.rs") || n.contains("w158/daemon.rs"))
            && prod.contains(
                "cgroup_unit_has_live_procs(\"aiops.slice\", \"sovereign-autocode.service\")",
            )
        {
            findings.push(make_finding(
                "AUTOCODE-LOCAL-REF-DEDUP-CRATE-DIVERSITY-AND-15M-SUPERVISOR-W158-003",
                Severity::High,
                "daemon.rs must check sovereign-autocode.service under autocode.slice (not aiops.slice)",
                f,
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r382_fc_and_w158_rules() {
        let all = BTreeSet::from([
            PalletKind::Core,
            PalletKind::FreshCredit,
            PalletKind::Agents,
            PalletKind::SovereignSrv,
        ]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &all).unwrap();
            let mut out = Vec::new();
            check_round382_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r382_fc/filters.rs",
            "pub struct AccessTracker { accesses: RwLock<HashMap<String, usize>> }"
        )
        .is_empty());
        assert!(!run("w158/converge.rs", "fn auto_converge_single_repo() {}").is_empty());
        assert!(!run("w158/autocode.rs", "fn resolve_task_from_ais_backlog() {}").is_empty());
        assert!(!run(
            "w158/daemon.rs",
            "let x = cgroup_unit_has_live_procs(\"aiops.slice\", \"sovereign-autocode.service\");"
        )
        .is_empty());
        assert!(run("w158/daemon.rs", "let x = cgroup_unit_has_live_procs(\"autocode.slice\", \"sovereign-autocode.service\");").is_empty());
    }
}
