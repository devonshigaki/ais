use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round79_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if norm.ends_with(".service") {
        check_systemd_r79(ctx.file, norm, ctx.raw, findings);
    } else if norm.ends_with(".yaml") || norm.ends_with(".yml") {
        check_prometheus_r79(ctx.file, ctx.raw, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r79(ctx.file, prod, findings);
    }
}

fn check_systemd_r79(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let has_explicit_root = content.lines().any(|l| l.trim() == "User=root");
    let has_seccomp = [
        "NoNewPrivileges=yes",
        "LockPersonality=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "ProtectKernelLogs=yes",
        "RestrictSUIDSGID=yes",
        "RestrictRealtime=yes",
        "SystemCallArchitectures=",
        "RestrictAddressFamilies=",
        "RestrictNamespaces=",
        "MemoryDenyWriteExecute=yes",
    ]
    .iter()
    .any(|d| content.contains(d));
    if has_explicit_root && has_seccomp {
        findings.push(make_finding(
            "SYSTEMD-NO-EXPLICIT-USER-ROOT-WITH-SECCOMP-001",
            Severity::Critical,
            "System units with seccomp/NNP directives must omit redundant User=root so systemd v255 preserves CAP_SETUID for setpriv",
            file.to_path_buf(),
            1,
        ));
    }
    if norm.ends_with("unified-dr.service") || norm.ends_with("verify-dr.service") {
        let missing_dr_sandbox = !content.contains("NoNewPrivileges=yes")
            || !content.contains("LockPersonality=yes")
            || !content.contains("RestrictSUIDSGID=yes")
            || !content.contains("SystemCallArchitectures=native")
            || content.contains("RestrictNamespaces=yes");
        if missing_dr_sandbox {
            findings.push(make_finding(
                "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
                Severity::High,
                "unified-dr/verify-dr services must enforce NNP/LockPersonality/RestrictSUIDSGID/native-arch while preserving netns/unshare",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_prometheus_r79(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if content.contains("SystemdUnitFailed")
        && !content.contains("avg_over_time(node_systemd_unit_state{state=\"failed\"}[")
    {
        findings.push(make_finding(
            "PROM-ONESHOT-FAILED-NYQUIST-WINDOW-001",
            Severity::High,
            "SystemdUnitFailed must use avg_over_time(node_systemd_unit_state{state=\"failed\"}[1m]) >= 0.5 so 30s crash-looping oneshots do not reset for: 1m",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r79(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn sh_out(") {
        findings.push(make_finding(
            "SRV-ZERO-SH-OUT-WRAPPER-001",
            Severity::Critical,
            "SovereignSrv crates must not define sh -c wrapper fn sh_out(",
            file.to_path_buf(),
            1,
        ));
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    let bad_sclient = (prod.contains("s_client")
        && (!prod.contains("-verify_hostname") || !prod.contains("-verify_return_error")))
        || (prod.contains("s_client")
            && (compact.contains("Command::new(\"sh\")")
                || compact.contains("Command::new(\"bash\")")));
    if bad_sclient {
        findings.push(make_finding(
            "TLS-VERIFY-HOSTNAME-AND-NO-SHELL-PIPE-001",
            Severity::Critical,
            "verify/ TLS checks must invoke openssl s_client directly with -verify_hostname and -verify_return_error (zero sh/bash pipes)",
            file.to_path_buf(),
            1,
        ));
    }

    let has_fail_open_stdin = [
        "write_child_stdin_checked(",
        "write_stdin_and_wait_checked(",
    ]
    .iter()
    .any(|fn_pat| {
        compact.split(fn_pat).skip(1).any(|tail| {
            let stmt = tail.split(';').next().unwrap_or("");
            stmt.contains(").is_ok(){")
        })
    });
    let has_curl_k_stdin = compact.split("Command::new(\"curl\")").skip(1).any(|tail| {
        let stmt = tail.split(';').next().unwrap_or("");
        stmt.contains("\"-K\"") && stmt.contains("\"-\"")
    });
    if has_fail_open_stdin || has_curl_k_stdin {
        findings.push(make_finding(
            "VERIFY-STDIN-CHECKED-FAIL-CLOSED-001",
            Severity::Critical,
            "verify/ must fail closed on write_child_stdin_checked errors and use native reqwest instead of curl -K -",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn round79_catches_sh_out_wrapper() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ops/host_ops.rs"),
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "fn sh_out(cmd: &str) -> String { cmd.to_string() }\n",
            &srv,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round79_rules(&bad, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "SRV-ZERO-SH-OUT-WRAPPER-001"));
    }
}
