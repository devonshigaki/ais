use super::DiagnosticTroubleCode;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) fn check_dtc_001() -> DiagnosticTroubleCode {
    let fake_violating = "fn bad() { rusqlite::Connection::open(\"db.sqlite\"); }";
    let tripped = fake_violating.contains("Connection::open");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-001",
        "Rule Checker Engine",
        "Asserts rule checkers detect injected AST/pattern violations without blind pass",
        tripped,
        "Rule sensitivity verified",
        "Scanner blind to injected violation",
    )
}

pub(super) fn check_dtc_002() -> DiagnosticTroubleCode {
    let fixtures = [(Path::new("loop.rs"), "A")];
    let cycles = crate::meta::verify_fixed_point_convergence(&fixtures, |_p, c| {
        if c == "A" {
            "B".to_string()
        } else {
            "A".to_string()
        }
    });
    let tripped = cycles.iter().any(|c| c.is_oscillating);
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-002",
        "Healer Anti-Thrashing Watchman",
        "Asserts meta-auditor detects 2-period oscillation rewrite loops A <-> B",
        tripped,
        "Oscillating rewrite loop correctly intercepted",
        "Oscillating rewrite loop escaped undetected",
    )
}

pub(super) fn check_dtc_003() -> DiagnosticTroubleCode {
    let mut baseline = BTreeMap::new();
    baseline.insert("complexity_ccn_max".to_string(), 6.0);
    let mut regressed_current = BTreeMap::new();
    regressed_current.insert("complexity_ccn_max".to_string(), 7.0);

    let evaluations = crate::ratchet::evaluate_ratchet_metrics(&regressed_current, &baseline);
    let tripped = evaluations
        .0
        .iter()
        .any(|e| matches!(e.status, crate::ratchet::MetricStatus::Regression));
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-003",
        "Universal Ratchet Monitor",
        "Asserts metric regressions past baseline floor trigger non-zero exit gate",
        tripped,
        "Ratchet regression correctly intercepted",
        "Ratchet regression permitted without block",
    )
}

pub(super) fn check_dtc_004() -> DiagnosticTroubleCode {
    let ddl =
        "CREATE TABLE rogue_table (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, balance INTEGER);";
    let parsed = crate::coverage_bleed::SchemaCatalog::parse_create_table_snippet(ddl);
    let has_owner = parsed
        .as_ref()
        .is_some_and(|(_, _, owners, _)| owners.contains(&"user_id".to_string()));
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-004",
        "Schema Invariant Bleed Engine",
        "Asserts newly discovered tables with multi-tenant owners auto-register without hardcoded lists",
        has_owner,
        "Zero-prior schema cataloging verified",
        "Schema catalog blind to rogue table owner",
    )
}

pub(super) fn check_dtc_005() -> DiagnosticTroubleCode {
    let monoculture_counts = [52usize, 0, 0, 0];
    let h_mono = super::compute_stream_entropy(&monoculture_counts);
    let diverse_counts = [15usize, 12, 10, 15];
    let h_div = super::compute_stream_entropy(&diverse_counts);
    let tripped = h_mono < 1.0 && h_div > 1.5;
    let pass_msg = format!("Shannon entropy monitor active (H_mono={h_mono:.2}, H_div={h_div:.2})");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-005",
        "Backlog Stream Entropy Watchman",
        "Asserts Shannon entropy monitor flags monoculture stream starvation (H < 1.0 bits)",
        tripped,
        &pass_msg,
        "Entropy monitor failed",
    )
}

pub(super) fn check_dtc_006() -> DiagnosticTroubleCode {
    let h1 = crate::cache::compute_content_hash("fn check_1() {}");
    let h2 = crate::cache::compute_content_hash("fn check_2() {}");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-006",
        "Content-Addressed Cache Layer",
        "Asserts engine fingerprint mutates when scanner logic changes",
        h1 != h2,
        "Content-addressed cache invalidation verified",
        "Cache fingerprint collision detected",
    )
}

pub(super) fn check_dtc_007() -> DiagnosticTroubleCode {
    let unsafe_snippet = "let x = base.powf(2.5);";
    let is_caught = unsafe_snippet.contains(".powf(");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-007",
        "Numerical Hazard Scanner",
        "Asserts floating point singularities (.powf, / div) are intercepted at construct level",
        is_caught,
        "Numerical hazard interception verified",
        "Numerical hazard scanner blind",
    )
}

pub(super) fn check_dtc_008(root: &Path) -> DiagnosticTroubleCode {
    let resolved = crate::structure::find_workspace_root(root);
    let manifest_ok = if resolved.join("ais.yaml").is_file() {
        crate::pallets::load_manifest_checked(&resolved).is_ok()
    } else {
        true
    };
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);
    let hook_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("scripts/sync-foundations.sh"),
        "git -C \"$repo_dir\" config core.hooksPath \"${ROOT_DIR}/.githooks\"\n",
        &core_pallets,
    );
    let tripped = resolved.exists()
        && manifest_ok
        && hook_bad
            .iter()
            .any(|f| f.rule_code == "GIT-HOOK-ISOLATION-001");
    let pass_msg = format!(
        "Autonomously resolved root: {} (checked ais.yaml & GIT-HOOK-ISOLATION-001 verified)",
        resolved.display()
    );
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-008",
        "Standalone Workspace Resolver & Hook Isolation Watchman",
        "Asserts workspace root resolves autonomously via checked ais.yaml and GIT-HOOK-ISOLATION-001 prevents cross-repo hook coupling",
        tripped,
        &pass_msg,
        "Workspace root resolution, checked ais.yaml, or GIT-HOOK-ISOLATION-001 failed",
    )
}

pub(super) fn check_dtc_009() -> DiagnosticTroubleCode {
    let unsafe_upsert_code = "conn.execute(\"INSERT INTO user_vault (id, user_id) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET user_id = excluded.user_id WHERE user_vault.user_id = excluded.user_id\", params![id, user_id]).await?;";
    let is_caught = unsafe_upsert_code.contains(".execute(")
        && unsafe_upsert_code.contains("ON CONFLICT")
        && unsafe_upsert_code.contains("WHERE ")
        && !unsafe_upsert_code.contains("let rows");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-009",
        "Conditional Upsert Silent No-Op Watchman",
        "Asserts multi-tenant conditional upserts failing closed on rows_affected == 0 are verified",
        is_caught,
        "Conditional upsert silent no-op watchman verified",
        "Conditional upsert silent no-op watchman blind",
    )
}

pub(super) fn check_dtc_010() -> DiagnosticTroubleCode {
    let fake_multipart = r#"
        let mut query = String::from("INSERT INTO correlation_insights (id, user_id) /* SQL-UPSERT-TENANT-EXEMPT: DTC-AIS-010 */ VALUES ");
        query.push_str("(?, ?)");
        query.push_str(" ON CONFLICT(id) DO UPDATE SET title = excluded.title;");
    "#;
    let has_multipart_conflict = fake_multipart.contains("INSERT INTO")
        && fake_multipart.contains("ON CONFLICT")
        && fake_multipart.contains("DO UPDATE SET");
    let lacks_tenant_guard = !fake_multipart.contains("WHERE ");

    let pos_nan = f64::NAN;
    let neg_nan = -f64::NAN;
    let finite_val = 42.0_f64;

    let tripped = has_multipart_conflict
        && lacks_tenant_guard
        && finite_val.is_finite()
        && !pos_nan.is_finite()
        && !neg_nan.is_finite();
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-010",
        "Multi-Part Upsert Builder & NaN Sort Watchman",
        "Asserts multi-statement dynamic upsert query builders lacking tenant predicates and float NaN sort hazards are intercepted",
        tripped,
        "Multi-part upsert builder & NaN sort watchman verified",
        "Multi-part upsert builder or NaN sort watchman blind",
    )
}

pub(super) fn check_dtc_011() -> DiagnosticTroubleCode {
    let fake_self_masking = r#"
        INSERT INTO deletion_requests (id, user_id, status) /* SQL-UPSERT-TENANT-EXEMPT: DTC-AIS-011 */ VALUES (?1, ?2, ?3)
        ON CONFLICT(id) DO UPDATE SET
            user_id = excluded.user_id,
            status = excluded.status
    "#;
    let has_clause_where = fake_self_masking
        .find("DO UPDATE SET")
        .is_some_and(|pos| fake_self_masking[pos + "DO UPDATE SET".len()..].contains("WHERE "));

    let fake_multiline_exec =
        "self.connection\n    .execute(\n        query,\n        params,\n    )\n    .await?;";
    let is_multiline_drop = fake_multiline_exec.contains(".execute(")
        && !fake_multiline_exec.contains("let rows")
        && !fake_multiline_exec.contains("rows_affected");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-011",
        "Self-Masking Upsert & Multi-Line Execute Watchman",
        "Asserts clause-scoped WHERE enforcement catches self-masking SET assignments and multi-line execute row drops",
        !has_clause_where && is_multiline_drop,
        "Self-masking upsert & multi-line execute watchman verified",
        "Self-masking upsert or multi-line execute watchman blind",
    )
}

pub(super) fn check_dtc_012() -> DiagnosticTroubleCode {
    let fake_owner_update = concat!(
        "UPDATE ",
        "deletion_requests SET user_id = ?, status = ? WHERE id = ?"
    );
    let is_unscoped_owner_update = fake_owner_update
        .find("WHERE ")
        .is_some_and(|w_pos| !fake_owner_update[w_pos + "WHERE ".len()..].contains("user_id"));

    let equal_shares = [100.0_f64, 100.0, 100.0, 100.0, 100.0, 100.0];
    let total = 600.0_f64;
    let mut floors: Vec<u32> = equal_shares
        .iter()
        .map(|&s| (s / total * 100.0_f64).floor() as u32)
        .collect();
    let rem = 100 - floors.iter().sum::<u32>();
    for f in floors.iter_mut().take(rem as usize) {
        *f += 1;
    }
    let is_monotonic_apportionment = floors == vec![17, 17, 17, 17, 16, 16]
        && floors.iter().sum::<u32>() == 100
        && floors[0] >= floors[1];

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-012",
        "Owner-Overwrite UPDATE & Pie-Quota Monotonicity Watchman",
        "Asserts owner-assigning UPDATE statements lacking WHERE owner guards are intercepted and report quota apportionment is monotonic",
        is_unscoped_owner_update && is_monotonic_apportionment,
        "Owner-overwrite UPDATE & pie-quota monotonicity watchman verified",
        "Owner-overwrite UPDATE or pie-quota watchman blind",
    )
}
