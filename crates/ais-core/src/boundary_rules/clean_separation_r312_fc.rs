use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round312_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_runtime_bin = ctx.norm.ends_with("product/mcp/src/main.rs")
        || ctx.norm.ends_with("product/engine/src/main.rs")
        || ctx.norm.ends_with("service/vote/src/main.rs")
        || ctx.norm.ends_with("service/media-gateway/src/main.rs")
        || ctx.norm.ends_with("service/meet/auth-rs/src/main.rs")
        || ctx
            .norm
            .ends_with("service/meet/transcriber-rs/src/main.rs")
        || ctx.norm.contains("r312_fc/bin_main.rs");
    if is_runtime_bin && prod.contains("async fn main()") && !prod.contains("SignalKind::terminate")
    {
        findings.push(make_finding(
            "SIGTERM-DRAIN-AND-NONBLOCKING-PERSIST-R312-FC-001",
            Severity::High,
            "Deployable server/daemon binaries must handle Unix SIGTERM (SignalKind::terminate) for graceful rolling deploys",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_sem_server = ctx.norm.ends_with("service/media-gateway/src/main.rs")
        || ctx.norm.ends_with("service/meet/auth-rs/src/main.rs")
        || ctx.norm.contains("r312_fc/sem_server.rs");
    if is_sem_server && prod.contains("conn_sem") && !prod.contains("acquire_many(") {
        findings.push(make_finding(
            "SIGTERM-DRAIN-AND-NONBLOCKING-PERSIST-R312-FC-001",
            Severity::High,
            "Semaphore-gated TCP servers must drain active permits via acquire_many() before exiting on SIGTERM/SIGINT",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_vote_handler = (ctx.norm.contains("service/vote/src/handlers/")
        || ctx.norm.contains("r312_fc/vote_handler.rs"))
        && prod.contains("lock.save();");
    if is_vote_handler {
        findings.push(make_finding(
            "SIGTERM-DRAIN-AND-NONBLOCKING-PERSIST-R312-FC-001",
            Severity::High,
            "vote handlers must snapshot and drop RwLockWriteGuard before calling flush_snapshot_async (never blocking fs::write under lock)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round312_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r312_fc_rules() {
        assert!(run(
            "relocated/r312_fc/bin_main.rs",
            "#[tokio::main] async fn main() { let _ = tokio::signal::ctrl_c().await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SIGTERM-DRAIN-AND-NONBLOCKING-PERSIST-R312-FC-001"));
    }
}
