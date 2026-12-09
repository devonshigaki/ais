use super::{extract_all_rust_fn_spans, make_finding, parse_yaml_docs, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w20_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_w20(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_w20(ctx, ctx.raw, findings);
    }
}

fn check_rust_w20(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let start_spans =
        extract_all_rust_fn_spans(prod, None, "evaluate_ns_pods_status_with_starting");
    for span in extract_all_rust_fn_spans(prod, None, "count_ns_pods_phase") {
        let mut combined = span.clone();
        for s in &start_spans {
            combined.push('\n');
            combined.push_str(s);
        }
        if !combined.contains("[\"started\"]") {
            findings.push(make_finding(
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
                Severity::High,
                "Workload pod readiness must inspect containerStatuses[].started so Sablier startupProbe cold-starts are distinguished from broken NotReady containers",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "check_workloads_health") {
        if !span.contains("check_vap_type_checking") {
            findings.push(make_finding(
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
                Severity::High,
                "check_workloads_health must verify ValidatingAdmissionPolicy typeChecking expressionWarnings == null via check_vap_type_checking",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("/etc/postfix/sasl_passwd")
        && (!prod.contains("umask 077")
            || !prod.contains("sasl_passwd.tmp")
            || !prod.contains("postmap /etc/postfix/sasl_passwd"))
    {
        findings.push(make_finding(
            "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001",
            Severity::High,
            "Postfix sasl_passwd updates must enforce umask 077, atomic .tmp rename, and postmap /etc/postfix/sasl_passwd",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_yaml_w20(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("ValidatingAdmissionPolicy") && !raw.contains("freshcredit-com") {
        return;
    }
    let docs = parse_yaml_docs(raw);
    let mut has_freshcredit_ns = false;
    let mut has_default_restricted_ns = false;
    let mut has_default_sa_no_automount = false;

    for doc in &docs {
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");

        if kind == "Namespace" && name == "freshcredit-com" {
            has_freshcredit_ns = true;
        }
        if kind == "Namespace" && name == "default" {
            let enf = doc
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("pod-security.kubernetes.io/enforce"))
                .and_then(|v| v.as_str());
            if enf == Some("restricted") {
                has_default_restricted_ns = true;
            }
        }
        if kind == "ServiceAccount"
            && name == "default"
            && doc
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                == Some("default")
            && doc
                .get("automountServiceAccountToken")
                .and_then(|v| v.as_bool())
                == Some(false)
        {
            has_default_sa_no_automount = true;
        }

        if kind == "ValidatingAdmissionPolicy" {
            let matches_non_replica = doc
                .get("spec")
                .and_then(|s| s.get("matchConstraints"))
                .and_then(|m| m.get("resourceRules"))
                .and_then(|r| r.as_sequence())
                .is_some_and(|rules| {
                    rules.iter().any(|rule| {
                        rule.get("resources")
                            .and_then(|res| res.as_sequence())
                            .is_some_and(|seq| {
                                seq.iter().any(|v| {
                                    matches!(
                                        v.as_str(),
                                        Some("pods" | "daemonsets" | "jobs" | "cronjobs")
                                    )
                                })
                            })
                    })
                });
            if matches_non_replica {
                if let Some(vals) = doc
                    .get("spec")
                    .and_then(|s| s.get("validations"))
                    .and_then(|v| v.as_sequence())
                {
                    let bad = vals.iter().any(|v| {
                        v.get("expression")
                            .and_then(|e| e.as_str())
                            .is_some_and(|e| e.contains("object.spec.replicas"))
                    });
                    if bad {
                        findings.push(make_finding(
                            "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
                            Severity::High,
                            format!("{name} spec.validations must not access object.spec.replicas directly across heterogeneous Pod/DaemonSet/Job kinds (move to spec.variables)"),
                            ctx.file.to_path_buf(),
                            1,
                        ));
                    }
                }
            }
        }
    }

    if has_freshcredit_ns && (!has_default_restricted_ns || !has_default_sa_no_automount) {
        findings.push(make_finding(
            "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
            Severity::High,
            "Namespace manifest must label `default` namespace pod-security=restricted and disable default ServiceAccount automountServiceAccountToken",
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

    #[test]
    fn srv_w20_catches_vap_typecheck_sablier_started_default_ns_and_postfix_sasl_race() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_vap = RoundScanCtx::new(
            Path::new("relocated/w20_vap.yaml"),
            "relocated/w20_vap.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-pss-and-digest-policy\nspec:\n  matchConstraints:\n    resourceRules:\n      - resources: [\"pods\", \"replicasets\"]\n  validations:\n    - expression: \"has(object.spec.replicas) && object.spec.replicas == 0\"\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_srv_w20_rules(&bad_vap, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001"));

        let bad_ns = RoundScanCtx::new(
            Path::new("relocated/w20_ns.yaml"),
            "relocated/w20_ns.yaml",
            "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: freshcredit-com\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_srv_w20_rules(&bad_ns, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001"));

        let bad_sasl = RoundScanCtx::new(
            Path::new("relocated/w20_brevo.rs"),
            "relocated/w20_brevo.rs",
            "fn sync_postfix_brevo_relay() { let _ = \"cat > /etc/postfix/sasl_passwd && chmod 0600 /etc/postfix/sasl_passwd\"; }\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_srv_w20_rules(&bad_sasl, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001"));
    }
}
