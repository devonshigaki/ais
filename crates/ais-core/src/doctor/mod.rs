//! AIS Self-Diagnostic & Adversarial Sabotage Testing Engine (OBD-II DTCs)
//!
//! Runs Core universal watchmen on every repository and loads project-specific
//! watchman pallets (`sovereign-srv`, `freshcredit`, `research`) strictly from
//! `ais.yaml` `pallets: [...]`.

mod pallet_freshcredit;
mod pallet_research;
mod pallet_sovereign_srv;
mod probes_core;
mod probes_core_ext;
mod probes_core_ext_v5;
mod probes_core_ext_v6;
mod probes_sql_num;

use crate::pallets::PalletKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticTroubleCode {
    pub dtc_code: String,
    pub component: String,
    pub description: String,
    pub tripped: bool,
    pub message: String,
}

impl DiagnosticTroubleCode {
    pub fn new(
        dtc_code: &str,
        component: &str,
        description: &str,
        tripped: bool,
        message: String,
    ) -> Self {
        Self {
            dtc_code: dtc_code.to_string(),
            component: component.to_string(),
            description: description.to_string(),
            tripped,
            message,
        }
    }

    pub(crate) fn from_pass(
        dtc_code: &str,
        component: &str,
        description: &str,
        passed: bool,
        pass_msg: &str,
        fail_msg: &str,
    ) -> Self {
        let message = if passed { pass_msg } else { fail_msg };
        Self::new(
            dtc_code,
            component,
            description,
            !passed,
            message.to_string(),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AisDoctorReport {
    pub active_pallets: Vec<String>,
    pub total_tests: usize,
    pub passed_tests: usize,
    pub failed_tests: usize,
    pub dtcs: Vec<DiagnosticTroubleCode>,
}

impl AisDoctorReport {
    fn record(&mut self, dtc: DiagnosticTroubleCode) {
        self.total_tests += 1;
        if dtc.tripped {
            self.failed_tests += 1;
        } else {
            self.passed_tests += 1;
        }
        self.dtcs.push(dtc);
    }
}

/// Compute Shannon entropy H(Stream) = -\sum p_i \log_2(p_i)
pub fn compute_stream_entropy(counts: &[usize]) -> f64 {
    let total: usize = counts.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0;
    for &c in counts {
        if c > 0 {
            let p = c as f64 / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn run_ais_doctor_diagnostics(root: &Path) -> AisDoctorReport {
    let pallets = crate::pallets::active_pallets(root);
    run_ais_doctor_diagnostics_with_pallets(root, &pallets)
}

pub fn run_ais_doctor_diagnostics_with_pallets(
    root: &Path,
    pallets: &BTreeSet<PalletKind>,
) -> AisDoctorReport {
    use rayon::prelude::*;

    let mut report = AisDoctorReport {
        active_pallets: pallets.iter().map(|p| p.id().to_string()).collect(),
        ..AisDoctorReport::default()
    };

    type ProbeFn<'a> = Box<dyn Fn() -> DiagnosticTroubleCode + Send + Sync + 'a>;
    let mut probes: Vec<ProbeFn<'_>> = Vec::with_capacity(640);
    macro_rules! push_probes {
        ($($e:expr),* $(,)?) => {
            $(probes.push(Box::new(move || $e));)*
        };
    }

    push_probes![
        probes_core::check_dtc_001(),
        probes_core::check_dtc_002(),
        probes_core::check_dtc_003(),
        probes_core::check_dtc_004(),
        probes_core::check_dtc_005(),
        probes_core::check_dtc_006(),
        probes_core::check_dtc_007(),
        probes_core::check_dtc_008(root),
        probes_core::check_dtc_009(),
        probes_core::check_dtc_010(),
        probes_core::check_dtc_011(),
        probes_core::check_dtc_012(),
        probes_sql_num::check_dtc_013(),
        probes_sql_num::check_dtc_014(),
        probes_sql_num::check_dtc_015(),
        probes_sql_num::check_dtc_016(),
        probes_sql_num::check_dtc_017(),
        probes_sql_num::check_dtc_018(),
        probes_core_ext::check_dtc_019_cgroup_envelope(),
        probes_core_ext::check_dtc_020_dual_queue_sysctl(),
        probes_core_ext::check_dtc_021_vendor_agnostic_port(),
        probes_core_ext::check_dtc_022_metamorphic_cst(),
        probes_core_ext::check_dtc_023_jwt_scope(),
        probes_core_ext::check_dtc_024_lens_security(root),
        probes_core_ext::check_dtc_025_singleton_cache(),
        probes_core_ext::check_dtc_026_truth_calibration(),
        probes_core_ext::check_dtc_027_disk_healer(),
        probes_core_ext::check_dtc_028_select_bleed(),
        probes_core_ext::check_dtc_029_reexport_blast_and_risk_calibration(),
        probes_core_ext::check_dtc_030_soundness_and_nan_powf(),
        probes_core_ext::check_dtc_031_k8s_pss_and_digests(),
        probes_core_ext::check_dtc_032_autoresearch_judge_confinement(),
        probes_core_ext::check_dtc_033_binary_attestation_and_evasion(),
        probes_core_ext::check_dtc_034_cache_and_rules_calibration(),
        probes_core_ext::check_dtc_035_deep_hardening_oracles(),
        probes_core_ext::check_dtc_036_kdf_fs_vap_deep_oracles(),
        probes_core_ext::check_dtc_037_warmup_and_sample_power(),
        probes_core_ext::check_dtc_038_perm_bm_and_lens_precision(),
        probes_core_ext::check_dtc_039_turbofish_and_quiesce_oracles(),
        probes_core_ext::check_dtc_040_alpha_spend_window_psi_and_turbofish_mask(),
        probes_core_ext::check_dtc_041_contemp_negative_control_oracle(),
        probes_core_ext::check_dtc_044_mcp_schema_conformance(root),
        probes_core_ext::check_dtc_045_reconciler_closure_and_new_rules(),
        probes_core_ext::check_dtc_046_taint_disambiguation_and_polyglot_deser(),
        probes_core_ext::check_dtc_047_comment_evasion_container_and_sandbox_oracles(),
        probes_core_ext::check_dtc_048_lexer_pkg_float_loop_and_test_vacuity(),
        probes_core_ext::check_dtc_049_migration_hpke_audit_and_causal_zi(),
        probes_core_ext::check_dtc_050_alias_deser_sqlite_drop_and_fdr_nan(),
        probes_core_ext::check_dtc_051_net_accept_secret_topology_and_carryover(),
        probes_core_ext::check_dtc_052_actuator_es6_method_and_ast_scan(),
        probes_core_ext::check_dtc_053_logical_py_lexer_sandbox_sqlite_and_lean(),
        probes_core_ext::check_dtc_054_prepeek_tsv_and_ratchet_atomicity(),
        probes_core_ext::check_dtc_055_audit_chain_shred_attrition_and_timeout_denom(),
        probes_core_ext::check_dtc_056_manifest_hpke_alias_sandbox_and_policy_gate(),
        probes_core_ext::check_dtc_057_ci_yaml_vault_path_boltz_edge_and_vcf_norm(),
        probes_core_ext::check_dtc_058_py_blast_multiline_span_and_reconciler_parity(),
        probes_core_ext::check_dtc_059_test_gap_js_token_and_formal_discovery(),
        probes_core_ext::check_dtc_060_mcp_preflight_cache_and_horizon8_rules(),
        probes_core_ext::check_dtc_061_clean_separation_and_debug_assert(),
        probes_core_ext::check_dtc_062_round2_parity_and_dag_oracles(),
        probes_core_ext::check_dtc_063_round3_script_safe_hpke_and_sync_oracles(),
        probes_core_ext::check_dtc_064_round4_layout_round7_and_capacity_oracles(),
        probes_core_ext::check_dtc_065_round5_sibling_rename_4repo_and_eval_durability(),
        probes_core_ext::check_dtc_066_raw_string_unsafe_and_core_tests(),
        probes_core_ext::check_dtc_067_round8_fee_stripe_ct_webhook_and_dp_odometer(),
        probes_core_ext::check_dtc_068_round9_agent_service_and_content_cascade(),
        probes_core_ext::check_dtc_069_round9_inline_cfg_and_zero_self_bleed(),
        probes_core_ext::check_dtc_070_v12_hardening_and_semantic_evasion(),
        probes_core_ext::check_dtc_071_v13_consolidation_forms_legal_and_harness(),
        probes_core_ext::check_dtc_072_round10_total_cmp_no_shell_and_sync_guard(),
        probes_core_ext::check_dtc_073_v14_wyoming_mail_gpu_bandit_ast(),
        probes_core_ext::check_dtc_074_v15_replay_broker_imap_bandit_and_zero_fp(),
        probes_core_ext::check_dtc_075_round10_parity_and_dual_scanner(),
        probes_core_ext::check_dtc_076_round12_shell_gov_imap_bandit_netpol(),
        probes_core_ext::check_dtc_077_round13_contract_bandit_kepler_netpol(),
        probes_core_ext::check_dtc_081_round14_beta_ingress_firewall_and_bandit(),
        probes_core_ext::check_dtc_082_round15_kepler_sablier_kv_and_reachability(),
        probes_core_ext::check_dtc_083_round16_failclosed_gov_recycle_stat_and_bandit(),
        probes_core_ext::check_dtc_085_round17_entity_forms_cal_v2_stat_beta_and_sablier_zero(),
        probes_core_ext::check_dtc_078_v15_closedloop_outbox_bearer_ingress(),
        probes_core_ext::check_dtc_079_v15_sqlite_feed_sandbox_tlc_cal(),
        probes_core_ext::check_dtc_080_v15_typed_fn_ptr_and_autoresearch_holdout(),
        probes_core_ext::check_dtc_083_round14_wire_documenso_snips_inner_scale(),
        probes_core_ext::check_dtc_082_v16_nomt_ipfs_ddl_and_sim_nested(),
        probes_core_ext::check_dtc_083_v16_bandit_simplex_publish_beta_and_cst_decoy(),
        probes_core_ext::check_dtc_084_v16_autoresearch_v4_subtractive_holdout(),
        probes_core_ext::check_dtc_089_v17_edge_ntp_idempotency_fs(),
        probes_core_ext::check_dtc_090_v17_same_name_impl_shadowing_cst(),
        probes_core_ext::check_dtc_091_v17_autoresearch_v5_holdout(),
        probes_core_ext::check_dtc_092_v18_subtree_prune_boot_github_sablier(),
        probes_core_ext::check_dtc_093_v18_mcp_root_idempotency_and_lockfile(),
        probes_core_ext::check_dtc_094_v18_causal_tx_stratified_by_and_ts_cst(),
        probes_core_ext::check_dtc_095_v18_autoresearch_v6_holdout(),
        probes_core_ext::check_dtc_096_v19_mail_crm_cal_website_and_proto_freshness(),
        probes_core_ext::check_dtc_097_v19_edge_replay_and_fenced_release(),
        probes_core_ext::check_dtc_098_v19_kepler_per_die_slew_and_multiseed_holdout(),
        probes_core_ext::check_dtc_099_v19_autoresearch_v7_holdout(),
        probes_core_ext::check_dtc_100_v20_cst_dominance_meet_dr_secretary_and_marketing(),
        probes_core_ext::check_dtc_101_v21_cst_dp_oracle_and_failclosed_bypass(),
        probes_core_ext::check_dtc_102_v23_twenty_rspamd_jitsi_traefik_failover_and_telemetry(),
        probes_core_ext::check_dtc_103_v24_crypto_math_stat_and_prompt_invariants(),
        probes_core_ext::check_dtc_104_v24_clean_separation_auth_ssr_and_brand(),
        probes_core_ext::check_dtc_105_v24_autoresearch_v8_holdout_and_taint(),
        probes_core_ext::check_dtc_106_v25_x402_nullifier_holm_and_cst_precision(),
        probes_core_ext::check_dtc_107_v26_session_ratelimit_and_sidecar_hardening(),
        probes_core_ext::check_dtc_108_v26_orphan_modules_relay_ssrf_and_mutation_lexer(),
        probes_core_ext::check_dtc_109_v26_autoresearch_v10_holdout(),
        probes_core_ext::check_dtc_110_v27_dp_cap_jwt_bearer_srm_and_forwarder(),
        probes_core_ext::check_dtc_111_v28_osv_mail_homoglyph_and_maint_grace(),
        probes_core_ext::check_dtc_112_v29_entity_cells_secretary_and_support_lead_split(),
        probes_core_ext::check_dtc_113_v30_masterlaw_total_gina_cellgemma_and_kepler(),
        probes_core_ext::check_dtc_114_v31_sim_failclosed_origin_and_jwt_oracle(),
        probes_core_ext::check_dtc_115_v32_agents_enclave_ssrf_mcp_mail_bandit_and_kepler(),
        probes_core_ext::check_dtc_116_v33_second_wave_hardening(),
        probes_core_ext::check_dtc_117_v34_typed_mcp_monotonic_fdr_and_cst_sqlite(),
        probes_core_ext::check_dtc_118_v35_mail_keyring_jitsi_drain_and_epsilon_bandit(),
        probes_core_ext::check_dtc_119_v36_gpu_raii_osv_atomic_claim_and_domain_authority(),
        probes_core_ext::check_dtc_120_v36_freshcredit_supply_chain_dp_sql_fk_and_ssrf(),
        probes_core_ext::check_dtc_121_v37_imap_literal_martingale_bandit_and_replay_lifecycle(),
        probes_core_ext::check_dtc_122_v38_mcp_origin_jitsi_sub_cal_strict_and_archive_0600(),
        probes_core_ext_v5::check_dtc_123_v39_keyring_mcp_ssrf_martingale_task_kind_and_sbom(),
        probes_core_ext_v5::check_dtc_124_v40_secretary_crm_schema_echo_and_dedup(),
        probes_core_ext_v5::check_dtc_125_v41_w3c_did_jws_fk_web_ttl_ab_docker_and_ais(),
        probes_core_ext_v5::check_dtc_126_v42_apollo_analytics_bandit_purity_and_mail_trash(),
        probes_core_ext_v5::check_dtc_127_v43_canary_substrate_legacy_crm_and_research(),
        probes_core_ext_v5::check_dtc_128_v44_nextjs_cvss_journal_enclave_and_shared_lexer(),
        probes_core_ext_v5::check_dtc_129_v45_db_sql_ssrf_did_jws_stat_and_parity(),
        probes_core_ext_v5::check_dtc_130_v46_research_cascade_social_bandit_apollo_and_edge(),
        probes_core_ext_v5::check_dtc_131_v47_hardened_http_ssrf_oauth_bandit_cascade_and_blocks(),
        probes_core_ext_v5::check_dtc_132_v48_smtp_apollo_keyring_stripe_support_edge_and_csp(),
        probes_core_ext_v5::check_dtc_133_v49_verifier_cors_docker_vitest_and_reconciler_totality(),
        probes_core_ext_v5::check_dtc_134_v50_oauth_revocation_social_health_eslint_and_dedup(),
        probes_core_ext_v5::check_dtc_135_v51_bandit_cdf_ddia_sqlite_wal_retry_after_and_workspace_parity(),
        probes_core_ext_v5::check_dtc_136_v53_report_drain_bandit_overlap_dockerignore_mw_dlq_and_reconciler_totality(),
        probes_core_ext_v5::check_dtc_137_v55_two_stage_fdr_outbox_attempts_ssot_bleed_and_js_lex(),
        probes_core_ext_v5::check_dtc_138_v57_rfc8601_fence_webhook_bandit_dlq_and_ts_bleed(),
        probes_core_ext_v5::check_dtc_139_v60_n8n_purge_pnpm_ci_rfc8601_ver_fdr_invariance_and_xff(),
        probes_core_ext_v5::check_dtc_140_v61_hogql_stripe_edge_webhook_and_symbol_bleed(),
        probes_core_ext_v5::check_dtc_141_v62_ingress_replay_path_mixed_stat_dlq_and_catalog(),
        probes_core_ext_v5::check_dtc_142_v65_webhook_ssrf_db_pool_ab_crm_and_dp_poison(),
        probes_core_ext_v5::check_dtc_143_v66_shared_pool_autocommit_dp_sync_base64_and_crm_fetch(),
        probes_core_ext_v5::check_dtc_144_v67_workspace_connect_wal_delta_crm_and_web_lead(),
        probes_core_ext_v5::check_dtc_145_v68_fl_wal_hosted_dp_crm_polyglot_and_web_leads(),
        probes_core_ext_v6::check_dtc_146_v69_crm_queue_meet_iso_psl_cloudrun_and_polyglot_sql(),
        probes_core_ext_v6::check_dtc_147_v71_sim_gina_twenty_layout_dashboards_and_cold_satellites(),
        probes_core_ext_v6::check_dtc_148_v74_twenty_webhook_probe_bijection_mail_phish_eod_keyring_and_vitals(),
        probes_core_ext_v6::check_dtc_149_v73_api_pool_fl_strict_gql_ast_web_stream_and_polyglot_tsc(),
        probes_core_ext_v6::check_dtc_150_v76_wave2_support_mail_billing_webhook_cvss4_and_social_gov(),
        probes_core_ext_v6::check_dtc_151_v78_ood_sql_graphql_js_tenant_and_polyglot_gates(),
        probes_core_ext_v6::check_dtc_152_v80_ai_gateway_draft_documenso_gpu_cursor_and_sablier(),
        probes_core_ext_v6::check_dtc_153_v81_plaid_token_mcp_origin_crm_and_web_pool(),
        probes_core_ext_v6::check_dtc_154_v83_k8s_label_apollo_twenty_unit_llama_slot_and_mail(),
        probes_core_ext_v6::check_dtc_155_v85_burst_model_p0_savepoint_and_no_xyz_in_com_crm(),
        probes_core_ext_v6::check_dtc_156_v86_sse_streaming_sablier_heavy_and_traefik_unbuffered(),
        probes_core_ext_v6::check_dtc_157_v87_zero_disallowed_pool_route_sync_mcp_ssrf_and_cf_safety(),
        probes_core_ext_v6::check_dtc_158_v88_kv_stride_p0_preempt_cadvisor_and_cascade_lock(),
        probes_core_ext_v6::check_dtc_159_v89_twenty_layout_graphql_ephemeral_ctx_and_sim_sync(),
        probes_core_ext_v6::check_dtc_160_v90_passive_ctx_p0_fallback_kepler_tjmax_and_bg_det(),
        probes_core_ext_v6::check_dtc_161_v91_auth_failclosed_oauth_vault_unified_cap_bridge_usb_and_ingest(),
        probes_core_ext_v6::check_dtc_162_v92_governance_enclave_cleanup_mime_and_systemone(),
        probes_core_ext_v6::check_dtc_163_v93_oauth_shred_dataplane_and_missingness(),
        probes_core_ext_v6::check_dtc_164_v94_roster_bijection_post_send_calendar_probe_and_mail_triage(),
        probes_core_ext_v6::check_dtc_165_v95_ai_gateway_usage_ctx_tool_budget_and_stale_stream(),
        probes_core_ext_v6::check_dtc_166_v96_fenced_cas_delete_idor_and_4way_bijection(),
        probes_core_ext_v6::check_dtc_167_v97_plaid_remove_gdpr_shred_sync_honesty_and_biostat_utc(),
        probes_core_ext_v6::check_dtc_168_v98_crm_gc_lead_grounding_digest_sieve_and_twenty_multi(),
        probes_core_ext_v6::check_dtc_169_v99_substrate_host_mail_osv_chmod_and_kubectl_diff(),
        probes_core_ext_v6::check_dtc_170_v100_anchor_nomt_proxy_ip_twenty_active_and_kswapd(),
        probes_core_ext_v6::check_dtc_171_v101_1hop_helper_plaid_webhook_gdpr_closure_and_biostat(),
        probes_core_ext_v6::check_dtc_172_v102_protocol_parity_k8s_least_priv_proxy_wg_and_crm_404(),
        probes_core_ext_v6::check_dtc_173_v103_plaid_query_gdpr_sqld_dp_and_biostat_roundtrip(),
        probes_core_ext_v6::check_dtc_174_v104_hrana_anchor_sqld_ledger_traefik_v3_and_endpointslice(),
        probes_core_ext_v6::check_dtc_175_v105_hrana_error_classifier_hotpath_alter_and_yanked_serde(),
        probes_core_ext_v6::check_dtc_176_v106_gdpr_staging_ssot_and_biostat_pending_entropy(),
        probes_core_ext_v6::check_dtc_177_v107_hrana_total_per_db_sim_ups_and_agent_determinism(),
        probes_core_ext_v6::check_dtc_178_v108_fn_agnostic_alter_tx_nonconst_sablier_and_nut_pollonly(),
        probes_core_ext_v6::check_dtc_179_v109_cross_pallet_alter_crm_recovery_imap_and_lockfile_serde(),
        probes_core_ext_v6::check_dtc_180_v110_gdpr_fk_failclosed_hotpath_ddl_biostat_bessel_and_manifest(),
        probes_core_ext_v6::check_dtc_181_v111_did_keypair_shadow_gdpr_merchant_diversity_and_osv_monotonicity(),
        probes_core_ext_v6::check_dtc_182_v112_atomic_gdpr_shred_jwt_clearsitedata_docas_strict_and_manifests(),
        probes_core_ext_v6::check_dtc_183_v113_zero_key_shadow_gdpr_embed_jwt_osv_delta_and_orthogonal_diversity(),
        probes_core_ext_v6::check_dtc_184_v114_gdpr_alias_mcp_shred_secret_digest_causal_backdoor_and_manifests(),
        probes_core_ext_v6::check_dtc_185_v115_nurture_rfc8058_deliverability_lead_disambiguation_and_brevo_subdomain(),
        probes_core_ext_v6::check_dtc_186_v116_outbox_defer_fellegi_domain_rfc2047_and_edge_unsub(),
        probes_core_ext_v6::check_dtc_187_v117_clean_crate_dedup_async_shred_local_sync_and_meta_dl(),
        probes_core_ext_v6::check_dtc_188_v118_brevo_wire_optout_reply_halt_fellegi_and_rfc8058_intent(),
        probes_core_ext_v6::check_dtc_189_v119_phantom_subdomains_edge_loop_besag_social_and_meetings(),
        probes_core_ext_v6::check_dtc_190_v120_vault_backup_satellite_auth_ab_holm_and_cv_metrics(),
        probes_core_ext_v6::check_dtc_191_v121_toolchain_org_sat_imap_sieve_openalex_stat_and_mcp_mrr(),
        probes_core_ext_v6::check_dtc_192_v122_reverse_dag_sw_cache_gdpr_410_and_biostat_cv(),
        probes_core_ext_v6::check_dtc_193_v123_ai_slot_opendkim_github_ssot_edge_replay_and_sablier(),
        probes_core_ext_v6::check_dtc_194_v124_crm_stage_a_external_lock_daily7_and_freshprotocol(),
        probes_core_ext_v6::check_dtc_195_v125_fc_bola_shred_storage_biostat_and_sync(),
        probes_core_ext_v6::check_dtc_196_v126_didkey_hrana_crm_tier_csp_eve_and_postfix(),
        probes_core_ext_v6::check_dtc_197_v127_integration_lifecycle_and_manifest_parity(),
        probes_core_ext_v6::check_dtc_198_v128_sqld_wire_dr_ingress_crm_cf_and_mail(),
        probes_core_ext_v6::check_dtc_199_v129_sync_revoke_oauth_env_and_biostat(),
        probes_core_ext_v6::check_dtc_200_v130_selfhost_multistage_and_freshprotocol_isolation(),
        probes_core_ext_v6::check_dtc_201_v131_separation_webview_redirect_and_biostat(),
        probes_core_ext_v6::check_dtc_202_v132_did_seed_dr_ui_keyring_telemetry_and_zaplit_cleanup(),
        probes_core_ext_v6::check_dtc_203_v133_apollo_tx_dr_restore_forms_ssot_and_cloudrun_iam(),
        probes_core_ext_v6::check_dtc_204_v134_ios_js_sqld_and_biostat_ssot(),
        probes_core_ext_v6::check_dtc_205_v135_promoter_lex_selfhost_sqld_norm_and_zaplit_n8n(),
        probes_core_ext_v6::check_dtc_206_v135_fc_js_xss_sqld_bijection_and_biostat(),
        probes_core_ext_v6::check_dtc_207_v136_sqld_hrana_macos_uri_biostat_and_lang_graph(),
        probes_core_ext_v6::check_dtc_208(),
        probes_core_ext_v6::check_dtc_209(),
        probes_core_ext_v6::check_dtc_210(),
        probes_core_ext_v6::check_dtc_211(),
        probes_core_ext_v6::check_dtc_212(),
        probes_core_ext_v6::check_dtc_213(),
        probes_core_ext_v6::check_dtc_214(),
        probes_core_ext_v6::check_dtc_215(),
        probes_core_ext_v6::check_dtc_216(),
        probes_core_ext_v6::check_dtc_217(),
        probes_core_ext_v6::check_dtc_218(),
        probes_core_ext_v6::check_dtc_219(),
        probes_core_ext_v6::check_dtc_220(),
        probes_core_ext_v6::check_dtc_221(),
        probes_core_ext_v6::check_dtc_222(),
        probes_core_ext_v6::check_dtc_223(),
        probes_core_ext_v6::check_dtc_224(),
        probes_core_ext_v6::check_dtc_225(),
        probes_core_ext_v6::check_dtc_226(),
        probes_core_ext_v6::check_dtc_227(),
        probes_core_ext_v6::check_dtc_228(),
        probes_core_ext_v6::check_dtc_229(),
        probes_core_ext_v6::check_dtc_230(),
        probes_core_ext_v6::check_dtc_231(),
        probes_core_ext_v6::check_dtc_232(),
        probes_core_ext_v6::check_dtc_233(),
        probes_core_ext_v6::check_dtc_234(),
        probes_core_ext_v6::check_dtc_235(),
        probes_core_ext_v6::check_dtc_236(),
        probes_core_ext_v6::check_dtc_237(),
        probes_core_ext_v6::check_dtc_238(),
        probes_core_ext_v6::check_dtc_239(),
        probes_core_ext_v6::check_dtc_240(),
        probes_core_ext_v6::check_dtc_241(),
        probes_core_ext_v6::check_dtc_242(),
        probes_core_ext_v6::check_dtc_243(),
        probes_core_ext_v6::check_dtc_244(),
        probes_core_ext_v6::check_dtc_245(),
        probes_core_ext_v6::check_dtc_246(),
        probes_core_ext_v6::check_dtc_247(),
        probes_core_ext_v6::check_dtc_248(),
        probes_core_ext_v6::check_dtc_249(),
        probes_core_ext_v6::check_dtc_250(),
        probes_core_ext_v6::check_dtc_251(),
        probes_core_ext_v6::check_dtc_252(),
        probes_core_ext_v6::check_dtc_253(),
        probes_core_ext_v6::check_dtc_254(),
        probes_core_ext_v6::check_dtc_255(),
        probes_core_ext_v6::check_dtc_256(),
        probes_core_ext_v6::check_dtc_257(),
        probes_core_ext_v6::check_dtc_258(),
        probes_core_ext_v6::check_dtc_259(),
        probes_core_ext_v6::check_dtc_260(),
        probes_core_ext_v6::check_dtc_261(),
        probes_core_ext_v6::check_dtc_262(),
        probes_core_ext_v6::check_dtc_263(),
        probes_core_ext_v6::check_dtc_264(),
        probes_core_ext_v6::check_dtc_265(),
        probes_core_ext_v6::check_dtc_266(),
        probes_core_ext_v6::check_dtc_267(),
        probes_core_ext_v6::check_dtc_268(),
        probes_core_ext_v6::check_dtc_269(),
        probes_core_ext_v6::check_dtc_270(),
        probes_core_ext_v6::check_dtc_271(),
        probes_core_ext_v6::check_dtc_272(),
        probes_core_ext_v6::check_dtc_273(),
        probes_core_ext_v6::check_dtc_274(),
        probes_core_ext_v6::check_dtc_275(),
        probes_core_ext_v6::check_dtc_276(),
        probes_core_ext_v6::check_dtc_277(),
        probes_core_ext_v6::check_dtc_278(),
        probes_core_ext_v6::check_dtc_279(),
        probes_core_ext_v6::check_dtc_280(),
        probes_core_ext_v6::check_dtc_281(),
        probes_core_ext_v6::check_dtc_282(),
    ];

    if pallets.contains(&PalletKind::SovereignSrv) {
        push_probes![
            pallet_sovereign_srv::check_dtc_srv_001(),
            pallet_sovereign_srv::check_dtc_srv_002(),
            pallet_sovereign_srv::check_dtc_srv_003(),
            pallet_sovereign_srv::check_dtc_srv_004(),
            pallet_sovereign_srv::check_dtc_srv_005(),
            pallet_sovereign_srv::check_dtc_srv_006(),
            pallet_sovereign_srv::check_dtc_srv_007(),
            pallet_sovereign_srv::check_dtc_srv_008(),
            pallet_sovereign_srv::check_dtc_srv_009(),
            pallet_sovereign_srv::check_dtc_srv_010(),
            pallet_sovereign_srv::check_dtc_srv_011(),
            pallet_sovereign_srv::check_dtc_srv_012(),
            pallet_sovereign_srv::check_dtc_srv_013(),
            pallet_sovereign_srv::check_dtc_srv_014(),
            pallet_sovereign_srv::check_dtc_srv_015(),
            pallet_sovereign_srv::check_dtc_srv_016(),
            pallet_sovereign_srv::check_dtc_srv_017(),
            pallet_sovereign_srv::check_dtc_srv_018(),
            pallet_sovereign_srv::check_dtc_srv_019(),
            pallet_sovereign_srv::check_dtc_srv_020(),
            pallet_sovereign_srv::check_dtc_srv_021(),
            pallet_sovereign_srv::check_dtc_srv_022(),
            pallet_sovereign_srv::check_dtc_srv_023(),
            pallet_sovereign_srv::check_dtc_srv_024(),
            pallet_sovereign_srv::check_dtc_srv_025(),
            pallet_sovereign_srv::check_dtc_srv_026(),
            pallet_sovereign_srv::check_dtc_srv_027(),
            pallet_sovereign_srv::check_dtc_srv_028(),
            pallet_sovereign_srv::check_dtc_srv_029(),
            pallet_sovereign_srv::check_dtc_srv_030(),
            pallet_sovereign_srv::check_dtc_srv_031(),
            pallet_sovereign_srv::check_dtc_srv_032(),
            pallet_sovereign_srv::check_dtc_srv_033(),
            pallet_sovereign_srv::check_dtc_srv_034(),
            pallet_sovereign_srv::check_dtc_srv_035(),
            pallet_sovereign_srv::check_dtc_srv_036(),
            pallet_sovereign_srv::check_dtc_srv_037(),
            pallet_sovereign_srv::check_dtc_srv_038(),
            pallet_sovereign_srv::check_dtc_srv_039(),
            pallet_sovereign_srv::check_dtc_srv_040(),
            pallet_sovereign_srv::check_dtc_srv_041(),
            pallet_sovereign_srv::check_dtc_srv_042(),
            pallet_sovereign_srv::check_dtc_srv_043(),
            pallet_sovereign_srv::check_dtc_srv_044(),
            pallet_sovereign_srv::check_dtc_srv_045(),
            pallet_sovereign_srv::check_dtc_srv_046(),
            pallet_sovereign_srv::check_dtc_srv_047(),
            pallet_sovereign_srv::check_dtc_srv_048(),
            pallet_sovereign_srv::check_dtc_srv_049(),
            pallet_sovereign_srv::check_dtc_srv_050(),
            pallet_sovereign_srv::check_dtc_srv_051(),
            pallet_sovereign_srv::check_dtc_srv_052(),
            pallet_sovereign_srv::check_dtc_srv_053(),
            pallet_sovereign_srv::check_dtc_srv_054(),
            pallet_sovereign_srv::check_dtc_srv_055(),
            pallet_sovereign_srv::check_dtc_srv_056(),
            pallet_sovereign_srv::check_dtc_srv_057(),
            pallet_sovereign_srv::check_dtc_srv_058(),
            pallet_sovereign_srv::check_dtc_srv_059(),
            pallet_sovereign_srv::check_dtc_srv_060(),
            pallet_sovereign_srv::check_dtc_srv_061(),
            pallet_sovereign_srv::check_dtc_srv_062(),
            pallet_sovereign_srv::check_dtc_srv_063(),
            pallet_sovereign_srv::check_dtc_srv_064(),
            pallet_sovereign_srv::check_dtc_srv_065(),
            pallet_sovereign_srv::check_dtc_srv_066(),
            pallet_sovereign_srv::check_dtc_srv_067(),
            pallet_sovereign_srv::check_dtc_srv_068(),
            pallet_sovereign_srv::check_dtc_srv_069(),
            pallet_sovereign_srv::check_dtc_srv_070(),
            pallet_sovereign_srv::check_dtc_srv_071(),
            pallet_sovereign_srv::check_dtc_srv_072(),
            pallet_sovereign_srv::check_dtc_srv_073(),
            pallet_sovereign_srv::check_dtc_srv_074(),
            pallet_sovereign_srv::check_dtc_srv_075(),
            pallet_sovereign_srv::check_dtc_srv_076(),
            pallet_sovereign_srv::check_dtc_srv_077(),
            pallet_sovereign_srv::check_dtc_srv_078(),
            pallet_sovereign_srv::check_dtc_srv_079(),
            pallet_sovereign_srv::check_dtc_srv_080(),
            pallet_sovereign_srv::check_dtc_srv_081(),
            pallet_sovereign_srv::check_dtc_srv_082(),
            pallet_sovereign_srv::check_dtc_srv_083(),
            pallet_sovereign_srv::check_dtc_srv_084(),
            pallet_sovereign_srv::check_dtc_srv_085(),
            pallet_sovereign_srv::check_dtc_srv_086(),
            pallet_sovereign_srv::check_dtc_srv_087(),
            pallet_sovereign_srv::check_dtc_srv_088(),
            pallet_sovereign_srv::check_dtc_srv_089(),
            pallet_sovereign_srv::check_dtc_srv_090(),
            pallet_sovereign_srv::check_dtc_srv_091(),
            pallet_sovereign_srv::check_dtc_srv_092(),
            pallet_sovereign_srv::check_dtc_srv_093(),
            pallet_sovereign_srv::check_dtc_srv_094(),
            pallet_sovereign_srv::check_dtc_srv_095(),
            pallet_sovereign_srv::check_dtc_srv_096(),
            pallet_sovereign_srv::check_dtc_srv_097(),
            pallet_sovereign_srv::check_dtc_srv_098(),
            pallet_sovereign_srv::check_dtc_srv_099(),
            pallet_sovereign_srv::check_dtc_srv_100(),
            pallet_sovereign_srv::check_dtc_srv_101(),
            pallet_sovereign_srv::check_dtc_srv_102(),
            pallet_sovereign_srv::check_dtc_srv_103(),
            pallet_sovereign_srv::check_dtc_srv_104(),
            pallet_sovereign_srv::check_dtc_srv_105(),
            pallet_sovereign_srv::check_dtc_srv_106(),
            pallet_sovereign_srv::check_dtc_srv_107(),
            pallet_sovereign_srv::check_dtc_srv_108(),
            pallet_sovereign_srv::check_dtc_srv_109(),
            pallet_sovereign_srv::check_dtc_srv_110(),
            pallet_sovereign_srv::check_dtc_srv_111(),
            pallet_sovereign_srv::check_dtc_srv_112(),
            pallet_sovereign_srv::check_dtc_srv_113(),
            pallet_sovereign_srv::check_dtc_srv_114(),
            pallet_sovereign_srv::check_dtc_srv_115(),
            pallet_sovereign_srv::check_dtc_srv_116(),
            pallet_sovereign_srv::check_dtc_srv_117(),
            pallet_sovereign_srv::check_dtc_srv_118(),
            pallet_sovereign_srv::check_dtc_srv_119(),
            pallet_sovereign_srv::check_dtc_srv_120(),
            pallet_sovereign_srv::check_dtc_srv_121(),
            pallet_sovereign_srv::check_dtc_srv_122(),
            pallet_sovereign_srv::check_dtc_srv_123(),
            pallet_sovereign_srv::check_dtc_srv_124(),
            pallet_sovereign_srv::check_dtc_srv_125(),
            pallet_sovereign_srv::check_dtc_srv_126(),
            pallet_sovereign_srv::check_dtc_srv_127(),
            pallet_sovereign_srv::check_dtc_srv_128(),
            pallet_sovereign_srv::check_dtc_srv_129(),
            pallet_sovereign_srv::check_dtc_srv_130(),
            pallet_sovereign_srv::check_dtc_srv_131(),
            pallet_sovereign_srv::check_dtc_srv_132(),
            pallet_sovereign_srv::check_dtc_srv_133(),
            pallet_sovereign_srv::check_dtc_srv_134(),
            pallet_sovereign_srv::check_dtc_srv_135(),
            pallet_sovereign_srv::check_dtc_srv_136(),
            pallet_sovereign_srv::check_dtc_srv_137(),
            pallet_sovereign_srv::check_dtc_srv_138(),
            pallet_sovereign_srv::check_dtc_srv_139(),
            pallet_sovereign_srv::check_dtc_srv_140(),
            pallet_sovereign_srv::check_dtc_srv_141(),
            pallet_sovereign_srv::check_dtc_srv_142(),
            pallet_sovereign_srv::check_dtc_srv_143(),
            pallet_sovereign_srv::check_dtc_srv_144(),
            pallet_sovereign_srv::check_dtc_srv_145(),
            pallet_sovereign_srv::check_dtc_srv_146(),
            pallet_sovereign_srv::check_dtc_srv_147(),
            pallet_sovereign_srv::check_dtc_srv_148(),
            pallet_sovereign_srv::check_dtc_srv_149(),
            pallet_sovereign_srv::check_dtc_srv_150(),
            pallet_sovereign_srv::check_dtc_srv_151(),
            pallet_sovereign_srv::check_dtc_srv_152(),
            pallet_sovereign_srv::check_dtc_srv_153(),
            pallet_sovereign_srv::check_dtc_srv_154(),
            pallet_sovereign_srv::check_dtc_srv_155(),
            pallet_sovereign_srv::check_dtc_srv_156(),
            pallet_sovereign_srv::check_dtc_srv_157(),
            pallet_sovereign_srv::check_dtc_srv_158(),
            pallet_sovereign_srv::check_dtc_srv_159(),
            pallet_sovereign_srv::check_dtc_srv_160(),
            pallet_sovereign_srv::check_dtc_srv_163(),
            pallet_sovereign_srv::check_dtc_srv_164(),
            pallet_sovereign_srv::check_dtc_srv_165(),
            pallet_sovereign_srv::check_dtc_srv_166(),
            pallet_sovereign_srv::check_dtc_srv_167(),
            pallet_sovereign_srv::check_dtc_srv_168(),
            pallet_sovereign_srv::check_dtc_srv_169(),
            pallet_sovereign_srv::check_dtc_srv_170(),
            pallet_sovereign_srv::check_dtc_srv_171(),
            pallet_sovereign_srv::check_dtc_srv_172(),
            pallet_sovereign_srv::check_dtc_srv_173(),
            pallet_sovereign_srv::check_dtc_srv_174(),
            pallet_sovereign_srv::check_dtc_srv_175(),
            pallet_sovereign_srv::check_dtc_srv_176(),
            pallet_sovereign_srv::check_dtc_srv_177(),
            pallet_sovereign_srv::check_dtc_srv_178(),
            pallet_sovereign_srv::check_dtc_srv_179(),
            pallet_sovereign_srv::check_dtc_srv_180(),
            pallet_sovereign_srv::check_dtc_srv_181(),
            pallet_sovereign_srv::check_dtc_srv_182(),
        ];
    }

    if pallets.contains(&PalletKind::FreshCredit) {
        push_probes![
            pallet_freshcredit::check_dtc_fc_001(),
            pallet_freshcredit::check_dtc_fc_002(root),
            pallet_freshcredit::check_dtc_fc_003(),
            pallet_freshcredit::check_dtc_fc_004(root),
            pallet_freshcredit::check_dtc_fc_005(root),
            pallet_freshcredit::check_dtc_fc_006(root),
            pallet_freshcredit::check_dtc_fc_007(root),
            pallet_freshcredit::check_dtc_fc_008(),
            pallet_freshcredit::check_dtc_fc_009(root),
            pallet_freshcredit::check_dtc_fc_010(root),
            pallet_freshcredit::check_dtc_fc_011(root),
            pallet_freshcredit::check_dtc_fc_012(root),
            pallet_freshcredit::check_dtc_fc_013(root),
            pallet_freshcredit::check_dtc_fc_014(root),
            pallet_freshcredit::check_dtc_fc_015(root),
            pallet_freshcredit::check_dtc_fc_016(root),
            pallet_freshcredit::check_dtc_fc_017(root),
            pallet_freshcredit::check_dtc_fc_018(root),
            pallet_freshcredit::check_dtc_fc_019(root),
            pallet_freshcredit::check_dtc_fc_020(root),
            pallet_freshcredit::check_dtc_fc_021(root),
            pallet_freshcredit::check_dtc_fc_022(root),
            pallet_freshcredit::check_dtc_fc_023(root),
            pallet_freshcredit::check_dtc_fc_024(root),
            pallet_freshcredit::check_dtc_fc_025(root),
            pallet_freshcredit::check_dtc_fc_026(root),
            pallet_freshcredit::check_dtc_fc_027(root),
            pallet_freshcredit::check_dtc_fc_028(root),
            pallet_freshcredit::check_dtc_fc_029(root),
            pallet_freshcredit::check_dtc_fc_030(root),
            pallet_freshcredit::check_dtc_fc_031(root),
            pallet_freshcredit::check_dtc_fc_032(root),
            pallet_freshcredit::check_dtc_fc_033(root),
            pallet_freshcredit::check_dtc_fc_034(root),
            pallet_freshcredit::check_dtc_fc_035(root),
            pallet_freshcredit::check_dtc_fc_036(root),
            pallet_freshcredit::check_dtc_fc_037(root),
            pallet_freshcredit::check_dtc_fc_038(root),
            pallet_freshcredit::check_dtc_fc_039(root),
            pallet_freshcredit::check_dtc_fc_040(root),
            pallet_freshcredit::check_dtc_fc_041(root),
            pallet_freshcredit::check_dtc_fc_042(root),
            pallet_freshcredit::check_dtc_fc_043(root),
            pallet_freshcredit::check_dtc_fc_044(root),
            pallet_freshcredit::check_dtc_fc_045(root),
            pallet_freshcredit::check_dtc_fc_046(root),
            pallet_freshcredit::check_dtc_fc_047(root),
            pallet_freshcredit::check_dtc_fc_048(root),
            pallet_freshcredit::check_dtc_fc_049(root),
            pallet_freshcredit::check_dtc_fc_050(root),
            pallet_freshcredit::check_dtc_fc_051(root),
            pallet_freshcredit::check_dtc_fc_052(root),
            pallet_freshcredit::check_dtc_fc_053(root),
            pallet_freshcredit::check_dtc_fc_054(root),
            pallet_freshcredit::check_dtc_fc_055(root),
            pallet_freshcredit::check_dtc_fc_056(root),
            pallet_freshcredit::check_dtc_fc_057(root),
            pallet_freshcredit::check_dtc_fc_058(root),
            pallet_freshcredit::check_dtc_fc_059(root),
            pallet_freshcredit::check_dtc_fc_060(root),
            pallet_freshcredit::check_dtc_fc_061(root),
            pallet_freshcredit::check_dtc_fc_062(root),
            pallet_freshcredit::check_dtc_fc_063(root),
            pallet_freshcredit::check_dtc_fc_064(root),
            pallet_freshcredit::check_dtc_fc_065(root),
            pallet_freshcredit::check_dtc_fc_066(root),
            pallet_freshcredit::check_dtc_fc_067(root),
            pallet_freshcredit::check_dtc_fc_068(root),
            pallet_freshcredit::check_dtc_fc_069(root),
            pallet_freshcredit::check_dtc_fc_070(root),
            pallet_freshcredit::check_dtc_fc_071(root),
            pallet_freshcredit::check_dtc_fc_072(root),
            pallet_freshcredit::check_dtc_fc_073(root),
            pallet_freshcredit::check_dtc_fc_074(root),
            pallet_freshcredit::check_dtc_fc_075(root),
            pallet_freshcredit::check_dtc_fc_076(root),
            pallet_freshcredit::check_dtc_fc_077(root),
            pallet_freshcredit::check_dtc_fc_078(root),
            pallet_freshcredit::check_dtc_fc_079(root),
            pallet_freshcredit::check_dtc_fc_080(root),
            pallet_freshcredit::check_dtc_fc_081(root),
            pallet_freshcredit::check_dtc_fc_082(root),
            pallet_freshcredit::check_dtc_fc_083(root),
            pallet_freshcredit::check_dtc_fc_084(root),
            pallet_freshcredit::check_dtc_fc_085(root),
            pallet_freshcredit::check_dtc_fc_086(root),
            pallet_freshcredit::check_dtc_fc_087(root),
            pallet_freshcredit::check_dtc_fc_088(root),
            pallet_freshcredit::check_dtc_fc_089(root),
            pallet_freshcredit::check_dtc_fc_090(root),
            pallet_freshcredit::check_dtc_fc_091(root),
            pallet_freshcredit::check_dtc_fc_092(root),
            pallet_freshcredit::check_dtc_fc_093(root),
            pallet_freshcredit::check_dtc_fc_094(root),
            pallet_freshcredit::check_dtc_fc_095(root),
            pallet_freshcredit::check_dtc_fc_096(root),
            pallet_freshcredit::check_dtc_fc_097(root),
            pallet_freshcredit::check_dtc_fc_098(root),
            pallet_freshcredit::check_dtc_fc_099(root),
            pallet_freshcredit::check_dtc_fc_100(root),
            pallet_freshcredit::check_dtc_fc_101(root),
            pallet_freshcredit::check_dtc_fc_102(root),
            pallet_freshcredit::check_dtc_fc_103(root),
            pallet_freshcredit::check_dtc_fc_104(root),
            pallet_freshcredit::check_dtc_fc_105(root),
            pallet_freshcredit::check_dtc_fc_106(root),
            pallet_freshcredit::check_dtc_fc_107(root),
            pallet_freshcredit::check_dtc_fc_108(root),
            pallet_freshcredit::check_dtc_fc_109(root),
            pallet_freshcredit::check_dtc_fc_110(root),
            pallet_freshcredit::check_dtc_fc_111(root),
            pallet_freshcredit::check_dtc_fc_112(root),
            pallet_freshcredit::check_dtc_fc_113(root),
            pallet_freshcredit::check_dtc_fc_114(root),
            pallet_freshcredit::check_dtc_fc_115(root),
            pallet_freshcredit::check_dtc_fc_116(root),
            pallet_freshcredit::check_dtc_fc_117(root),
            pallet_freshcredit::check_dtc_fc_118(root),
            pallet_freshcredit::check_dtc_fc_119(root),
            pallet_freshcredit::check_dtc_fc_120(root),
            pallet_freshcredit::check_dtc_fc_121(root),
            pallet_freshcredit::check_dtc_fc_122(root),
            pallet_freshcredit::check_dtc_fc_123(root),
            pallet_freshcredit::check_dtc_fc_124(root),
            pallet_freshcredit::check_dtc_fc_125(root),
            pallet_freshcredit::check_dtc_fc_126(root),
            pallet_freshcredit::check_dtc_fc_127(root),
        ];
    }

    if pallets.contains(&PalletKind::Research) {
        push_probes![
            pallet_research::check_dtc_020(),
            pallet_research::check_dtc_021(),
            pallet_research::check_dtc_022(),
            pallet_research::check_dtc_023(),
            pallet_research::check_dtc_024(),
            pallet_research::check_dtc_025(),
            pallet_research::check_dtc_026(),
            pallet_research::check_dtc_027(),
            pallet_research::check_dtc_028(),
            pallet_research::check_dtc_029(),
            pallet_research::check_dtc_030(),
            pallet_research::check_dtc_031(),
            pallet_research::check_dtc_032(),
            pallet_research::check_dtc_033_custody_isolation(),
            pallet_research::check_dtc_034_sim_bijection_and_docas_coupling(),
            pallet_research::check_dtc_035_cellgemma_residual_fdr_and_pde(),
            pallet_research::check_dtc_036_cellgemma_decoder_contract(),
            pallet_research::check_dtc_037_r139_ssot_totality_and_bio_license(),
        ];
    }

    let dtcs: Vec<DiagnosticTroubleCode> = probes.par_iter().map(|probe| probe()).collect();
    for dtc in dtcs {
        report.record(dtc);
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ais_doctor_core_only_isolates_project_pallets() {
        let root = Path::new(".");
        let core_only = BTreeSet::from([PalletKind::Core]);
        let report = run_ais_doctor_diagnostics_with_pallets(root, &core_only);
        let tripped: Vec<_> = report.dtcs.iter().filter(|d| d.tripped).collect();
        assert_eq!(report.failed_tests, 0, "Core DTCs failed: {tripped:?}");
        assert_eq!(report.passed_tests, report.total_tests);
        assert!(report.total_tests >= 113);
        assert!(!report
            .dtcs
            .iter()
            .any(|d| d.dtc_code.starts_with("DTC-FC-")));
        assert!(!report
            .dtcs
            .iter()
            .any(|d| d.dtc_code.starts_with("DTC-SRV-")));
        assert!(!report
            .dtcs
            .iter()
            .any(|d| d.dtc_code.starts_with("DTC-RES-")));
    }

    #[test]
    fn test_ais_doctor_all_pallets_pass() {
        let root = Path::new(".");
        let all = crate::pallets::all_pallets();
        let report = run_ais_doctor_diagnostics_with_pallets(root, &all);
        let tripped: Vec<_> = report.dtcs.iter().filter(|d| d.tripped).collect();
        assert_eq!(
            report.failed_tests, 0,
            "All-pallet DTCs failed: {tripped:?}"
        );
        assert_eq!(report.passed_tests, report.total_tests);
        assert!(report.total_tests >= 186);
    }
}
