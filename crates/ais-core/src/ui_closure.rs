//! Pallet-Agnostic UI CSS Closure, Tailwind Freshness & Next.js Route Reachability Engine
//!
//! Enforces three deterministic, zero-Node-subprocess frontend correctness invariants:
//! - `UI-CSS-CLOSURE-001`: Escape-aware CSS class closure across HTML templates vs compiled
//!   stylesheets, inline `<style>` blocks, and JS DOM hooks.
//! - `UI-TAILWIND-FRESH-002`: Ensures compiled Tailwind CSS output is newer than its
//!   `tailwind.config.js` and source CSS entrypoint.
//! - `WIRING-NEXT-001`: Constrained Next.js App Router internal link reachability.

use crate::findings::{Finding, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

static TEMPLATE_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\{%.*?%\}|\{\{.*?\}\}").unwrap_or_else(|e| panic!("{e}")));
static CLASS_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bclass="([^"]+)""#).unwrap_or_else(|e| panic!("{e}")));
static STYLE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<style[^>]*>(.*?)</style>").unwrap_or_else(|e| panic!("{e}"))
});
static SCRIPT_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<script[^>]*>(.*?)</script>").unwrap_or_else(|e| panic!("{e}"))
});
static IDENT_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z0-9_-]+").unwrap_or_else(|e| panic!("{e}")));
static TSX_HREF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bhref=["'](/[^"'#?]*)["']"#).unwrap_or_else(|e| panic!("{e}")));

const DEFAULT_KNOWN_LOCALES: &[&str] = &[
    "en", "es", "fr", "de", "pt", "ja", "ko", "zh", "it", "nl", "pl", "ru", "ar", "hi",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UiAuditReport {
    pub templates_scanned: usize,
    pub nextjs_sites_scanned: usize,
    pub undefined_css_classes: BTreeMap<String, usize>,
    pub undefined_css_uses: usize,
    pub stale_tailwind_outputs: Vec<PathBuf>,
    pub broken_nextjs_links: Vec<BrokenNextLink>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenNextLink {
    pub site: String,
    pub file: PathBuf,
    pub href: String,
}

fn css_escape_class(cls: &str) -> String {
    let mut out = String::with_capacity(cls.len() + 8);
    out.push('.');
    for ch in cls.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('\\');
            out.push(ch);
        }
    }
    out
}

fn is_valid_class_token(tok: &str) -> bool {
    let mut chars = tok.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => true,
        Some('-') => chars.next().is_some_and(|c| c.is_ascii_alphabetic()),
        _ => false,
    }
}

fn strip_variant_prefix(raw: &str) -> &str {
    let mut bracket_depth = 0usize;
    let mut last_colon = None;
    for (i, ch) in raw.char_indices() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ':' if bracket_depth == 0 => last_colon = Some(i),
            _ => {}
        }
    }
    last_colon
        .map_or(raw, |i| &raw[i + 1..])
        .trim_start_matches('!')
}

fn collect_files_with_ext(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return Vec::new();
    }
    WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "node_modules" | ".next" | "target" | ".git" | "dist" | "build"
            )
        })
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(ext)))
        })
        .collect()
}

fn check_tailwind_freshness(root: &Path, app_dir: &Path, report: &mut UiAuditReport) {
    let cfg_path = app_dir.join("tailwind.config.js");
    let compiled_path = app_dir.join("static/css/tailwind.css");
    let theme_path = app_dir.join("static/css/theme.css");
    if !cfg_path.is_file() || !compiled_path.is_file() {
        return;
    }
    let Ok(out_mtime) = fs::metadata(&compiled_path).and_then(|m| m.modified()) else {
        return;
    };
    let mut newest_input = None;
    for src in [&cfg_path, &theme_path] {
        if let Ok(m) = fs::metadata(src).and_then(|m| m.modified()) {
            if newest_input.is_none_or(|cur| m > cur) {
                newest_input = Some(m);
            }
        }
    }
    if newest_input.is_some_and(|inp| inp > out_mtime) {
        let rel = compiled_path
            .strip_prefix(root)
            .unwrap_or(&compiled_path)
            .to_path_buf();
        report.stale_tailwind_outputs.push(rel.clone());
        report.findings.push(Finding::new(
            "UI-TAILWIND-FRESH-002",
            Severity::Medium,
            format!(
                "Compiled Tailwind stylesheet {} is older than tailwind.config.js or theme.css; rebuild via Tailwind CLI",
                rel.display()
            ),
            rel,
            1,
        ));
    }
}

/// Evaluate escape-aware CSS class closure across an app's HTML templates, stylesheets, and JS hooks.
pub fn audit_template_css_closure(
    root: &Path,
    template_dir: &Path,
    css_dir: &Path,
    js_dir: &Path,
    report: &mut UiAuditReport,
) {
    if !template_dir.is_dir() {
        return;
    }
    let html_files = collect_files_with_ext(template_dir, &["html"]);
    let css_files = collect_files_with_ext(css_dir, &["css"]);
    let js_files = collect_files_with_ext(js_dir, &["js", "mjs"]);

    let mut css_corpus = String::new();
    for f in &css_files {
        if let Ok(raw) = fs::read_to_string(f) {
            css_corpus.push_str(&raw);
            css_corpus.push('\n');
        }
    }

    let mut js_words = BTreeSet::new();
    for f in &js_files {
        if let Ok(raw) = fs::read_to_string(f) {
            for m in IDENT_WORD_RE.find_iter(&raw) {
                js_words.insert(m.as_str().to_string());
            }
        }
    }

    let mut used: BTreeMap<String, (usize, PathBuf)> = BTreeMap::new();
    for f in &html_files {
        let Ok(raw) = fs::read_to_string(f) else {
            continue;
        };
        report.templates_scanned += 1;
        for cap in STYLE_TAG_RE.captures_iter(&raw) {
            if let Some(m) = cap.get(1) {
                let style_body = m.as_str();
                css_corpus.push_str(style_body);
                css_corpus.push('\n');
                // UI-THEME-POLARITY-003: Reject inline :root blocks locking --background to pure black.
                if let Some(root_idx) = style_body.find(":root") {
                    let tail = &style_body[root_idx..];
                    if let Some(end_brace) = tail.find('}') {
                        let root_block = &tail[..end_brace];
                        if root_block.contains("--background: 0 0% 0%")
                            || root_block.contains("--background: #000")
                        {
                            let rel = f.strip_prefix(root).unwrap_or(f).to_path_buf();
                            report.findings.push(Finding::new(
                                "UI-THEME-POLARITY-003",
                                Severity::High,
                                "Inline :root block locks --background to dark (#000 / 0 0% 0%), disabling Light Mode polarity switching; move dark tokens under .dark",
                                rel,
                                1,
                            ));
                        }
                    }
                }
            }
        }
        for cap in SCRIPT_TAG_RE.captures_iter(&raw) {
            if let Some(m) = cap.get(1) {
                let script_body = m.as_str();
                if script_body.contains(".innerHTML +=") && script_body.contains("${") {
                    let rel = f.strip_prefix(root).unwrap_or(f).to_path_buf();
                    report.findings.push(Finding::new(
                        "SEC-DOM-XSS-INNERHTML-001",
                        Severity::High,
                        "Inline script uses `.innerHTML +=` with template interpolation `${...}`; replace with createElement() + textContent",
                        rel,
                        1,
                    ));
                }
                for w in IDENT_WORD_RE.find_iter(script_body) {
                    js_words.insert(w.as_str().to_string());
                }
            }
        }
        let without_scripts = SCRIPT_TAG_RE.replace_all(&raw, " ");
        let cleaned = TEMPLATE_TAG_RE.replace_all(&without_scripts, " ");
        for cap in CLASS_ATTR_RE.captures_iter(&cleaned) {
            let Some(attr) = cap.get(1) else {
                continue;
            };
            for raw_tok in attr.as_str().split_whitespace() {
                let tok = raw_tok.trim_start_matches('!');
                if !is_valid_class_token(strip_variant_prefix(tok)) {
                    continue;
                }
                let rel = f.strip_prefix(root).unwrap_or(f).to_path_buf();
                used.entry(tok.to_string())
                    .and_modify(|(c, _)| *c += 1)
                    .or_insert((1, rel));
            }
        }
    }

    for (cls, (count, sample_file)) in used {
        if js_words.contains(&cls) || js_words.contains(strip_variant_prefix(&cls)) {
            continue;
        }
        let escaped_full = css_escape_class(&cls);
        let escaped_base = css_escape_class(strip_variant_prefix(&cls));
        let raw_sel = format!(".{cls}");
        if css_corpus.contains(&escaped_full)
            || css_corpus.contains(&escaped_base)
            || css_corpus.contains(&raw_sel)
        {
            continue;
        }
        report.undefined_css_uses += count;
        report.undefined_css_classes.insert(cls.clone(), count);
        report.findings.push(Finding::new(
            "UI-CSS-CLOSURE-001",
            Severity::Medium,
            format!(
                "CSS class '{cls}' ({count} template use(s)) has no matching selector in compiled CSS, inline <style>, or JS hooks"
            ),
            sample_file,
            1,
        ));
    }
}

fn discover_nextjs_locales(site_dir: &Path) -> BTreeSet<String> {
    let mut locales = BTreeSet::new();
    let messages_dir = site_dir.join("messages");
    if messages_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&messages_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        locales.insert(stem.to_string());
                    }
                }
            }
        }
    }
    if locales.is_empty() {
        for loc in DEFAULT_KNOWN_LOCALES {
            locales.insert((*loc).to_string());
        }
    }
    locales
}

fn nextjs_route_matches(route_pattern: &str, candidate: &str, locales: &BTreeSet<String>) -> bool {
    if route_pattern == candidate {
        return true;
    }
    let pat_segs: Vec<&str> = route_pattern.split('/').filter(|s| !s.is_empty()).collect();
    let cand_segs: Vec<&str> = candidate.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.len() != cand_segs.len() {
        if let Some((idx, _)) = pat_segs
            .iter()
            .enumerate()
            .find(|(_, s)| s.starts_with("[..."))
        {
            return cand_segs.len() >= idx && pat_segs[..idx] == cand_segs[..idx];
        }
        return false;
    }
    for (p, c) in pat_segs.iter().zip(cand_segs.iter()) {
        if *p == "[locale]" {
            if !locales.contains(*c) {
                return false;
            }
        } else if p.starts_with('[') && p.ends_with(']') {
            continue;
        } else if p != c {
            return false;
        }
    }
    true
}

/// Audit a Next.js App Router directory for broken internal links using constrained `[locale]` matching.
pub fn audit_nextjs_site_links(root: &Path, site_dir: &Path, report: &mut UiAuditReport) {
    let app_dir = site_dir.join("app");
    if !app_dir.is_dir() {
        return;
    }
    report.nextjs_sites_scanned += 1;
    let site_name = site_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("website")
        .to_string();
    let locales = discover_nextjs_locales(site_dir);

    let mut routes = BTreeSet::new();
    routes.insert("/".to_string());
    for entry in collect_files_with_ext(&app_dir, &["tsx", "ts", "jsx", "js"]) {
        let name = entry.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(
            name,
            "page.tsx" | "page.ts" | "page.jsx" | "page.js" | "route.ts" | "route.js"
        ) {
            continue;
        }
        let Some(parent) = entry.parent() else {
            continue;
        };
        let Ok(rel) = parent.strip_prefix(&app_dir) else {
            continue;
        };
        let segs: Vec<&str> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .filter(|s| !(s.starts_with('(') && s.ends_with(')')))
            .collect();
        let route = if segs.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segs.join("/"))
        };
        if let Some(locale_less) = route.strip_prefix("/[locale]") {
            routes.insert(if locale_less.is_empty() {
                "/".to_string()
            } else {
                locale_less.to_string()
            });
        }
        routes.insert(route);
    }

    let mut public_files = BTreeSet::new();
    let pub_dir = site_dir.join("public");
    if pub_dir.is_dir() {
        for e in WalkDir::new(&pub_dir).into_iter().filter_map(Result::ok) {
            if e.file_type().is_file() {
                if let Ok(rel) = e.path().strip_prefix(&pub_dir) {
                    public_files.insert(format!("/{}", rel.to_string_lossy().replace('\\', "/")));
                }
            }
        }
    }

    let mut seen_broken = BTreeSet::new();
    for f in collect_files_with_ext(site_dir, &["tsx", "jsx"]) {
        let Ok(raw) = fs::read_to_string(&f) else {
            continue;
        };
        for cap in TSX_HREF_RE.captures_iter(&raw) {
            let Some(m) = cap.get(1) else {
                continue;
            };
            let raw_href = m.as_str();
            if raw_href.starts_with("//") || raw_href.contains("${") {
                continue;
            }
            let norm = raw_href.trim_end_matches('/');
            let norm = if norm.is_empty() { "/" } else { norm };
            if public_files.contains(raw_href) || public_files.contains(norm) {
                continue;
            }
            let matched = routes
                .iter()
                .any(|r| nextjs_route_matches(r, norm, &locales));
            if !matched {
                let rel = f.strip_prefix(root).unwrap_or(&f).to_path_buf();
                if seen_broken.insert((rel.clone(), norm.to_string())) {
                    report.broken_nextjs_links.push(BrokenNextLink {
                        site: site_name.clone(),
                        file: rel.clone(),
                        href: norm.to_string(),
                    });
                    report.findings.push(Finding::new(
                        "WIRING-NEXT-001",
                        Severity::High,
                        format!(
                            "Next.js site '{site_name}' links to '{norm}' which matches no App Router page/route (constrained [locale] matching)"
                        ),
                        rel,
                        1,
                    ));
                }
            }
        }
    }
}

/// Run the full pallet-agnostic UI closure, Tailwind freshness, and Next.js reachability audit.
pub fn run_ui_closure_audit(root: &Path) -> UiAuditReport {
    let digest = crate::cache::workspace_stat_digest(root);
    let eng_fp = crate::cache::compute_engine_fingerprint(root);
    let mut layer_cache = crate::cache::load_layer_cache(root, eng_fp);
    if let Some((cached_digest, ref rep)) = layer_cache.cached_ui_closure {
        if cached_digest == digest {
            return rep.clone();
        }
    }

    let mut report = UiAuditReport::default();
    let manifest = crate::pallets::load_manifest(root);

    if let Some(theme) = manifest.theme {
        let css_dir = theme
            .compiled_css
            .as_deref()
            .map(PathBuf::from)
            .and_then(|p| p.parent().map(|d| root.join(d)))
            .unwrap_or_else(|| root.join("static/css"));
        for tdir in &theme.template_dirs {
            let js_dir = theme
                .js_dirs
                .first()
                .map(|j| root.join(j))
                .unwrap_or_else(|| root.join("static/js"));
            audit_template_css_closure(root, &root.join(tdir), &css_dir, &js_dir, &mut report);
        }
        if let Some(tw) = &theme.tailwind_config {
            if let Some(app_dir) = root.join(tw).parent() {
                check_tailwind_freshness(root, app_dir, &mut report);
            }
        }
    } else {
        // Repo-agnostic discovery: locate any app directory containing `tailwind.config.js` + `templates/` + `static/css/`.
        for entry in WalkDir::new(root)
            .max_depth(4)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                !matches!(
                    n.as_ref(),
                    "node_modules" | ".next" | "target" | ".git" | "dist" | "build" | ".ais"
                )
            })
            .filter_map(Result::ok)
        {
            if entry.file_type().is_file() && entry.file_name() == "tailwind.config.js" {
                if let Some(app_dir) = entry.path().parent() {
                    if app_dir.join("templates").is_dir() && app_dir.join("static/css").is_dir() {
                        check_tailwind_freshness(root, app_dir, &mut report);
                        audit_template_css_closure(
                            root,
                            &app_dir.join("templates"),
                            &app_dir.join("static/css"),
                            &app_dir.join("static/js"),
                            &mut report,
                        );
                    }
                }
            }
        }
    }

    // Repo-agnostic Next.js App Router discovery: any directory (depth <= 5) with `app/` + `next.config.{mjs,ts,js}`.
    let mut next_sites = BTreeSet::new();
    for entry in WalkDir::new(root)
        .max_depth(5)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "node_modules" | ".next" | "target" | ".git" | "dist" | "build" | ".ais"
            )
        })
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy();
            if matches!(
                name.as_ref(),
                "next.config.mjs" | "next.config.ts" | "next.config.js"
            ) {
                if let Some(site_dir) = entry.path().parent() {
                    if site_dir.join("app").is_dir() {
                        next_sites.insert(site_dir.to_path_buf());
                    }
                }
            }
        }
    }
    for site_dir in next_sites {
        audit_nextjs_site_links(root, &site_dir, &mut report);
    }

    layer_cache.cached_ui_closure = Some((digest, report.clone()));
    crate::cache::save_layer_cache(root, &layer_cache);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_css_escape_and_variant_stripping() {
        assert_eq!(css_escape_class("text-[10px]"), ".text-\\[10px\\]");
        assert_eq!(css_escape_class("bg-muted/50"), ".bg-muted\\/50");
        assert_eq!(strip_variant_prefix("md:hover:bg-card/80"), "bg-card/80");
        assert_eq!(strip_variant_prefix("!text-[11px]"), "text-[11px]");
        assert_eq!(strip_variant_prefix("min-w-[560px]"), "min-w-[560px]");
    }

    #[test]
    fn test_constrained_nextjs_locale_matching_rejects_docs_spoof() {
        let mut locales = BTreeSet::new();
        locales.insert("en".to_string());
        locales.insert("es".to_string());
        assert!(nextjs_route_matches("/[locale]", "/en", &locales));
        assert!(nextjs_route_matches(
            "/[locale]/pricing",
            "/es/pricing",
            &locales
        ));
        assert!(!nextjs_route_matches(
            "/[locale]/research",
            "/docs/research",
            &locales
        ));
        assert!(nextjs_route_matches(
            "/docs/[...slug]",
            "/docs/a/b/c",
            &locales
        ));
    }

    #[test]
    fn test_ui_closure_detects_missing_class_and_ignores_js_hooks() {
        let tmp = std::env::temp_dir().join(format!("ais_ui_closure_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("templates")).unwrap();
        fs::create_dir_all(tmp.join("static/css")).unwrap();
        fs::create_dir_all(tmp.join("static/js")).unwrap();
        fs::write(
            tmp.join("static/css/tailwind.css"),
            ".text-\\[10px\\]{font-size:10px}.bg-card{background:#000}",
        )
        .unwrap();
        fs::write(
            tmp.join("static/js/app.js"),
            "document.querySelectorAll('.js-modal-trigger').forEach(() => {});",
        )
        .unwrap();
        fs::write(
            tmp.join("templates/index.html"),
            r#"<div class="text-[10px] bg-card js-modal-trigger missing-token {% if x %}bg-card{% endif %}"></div>"#,
        )
        .unwrap();
        let mut report = UiAuditReport::default();
        audit_template_css_closure(
            &tmp,
            &tmp.join("templates"),
            &tmp.join("static/css"),
            &tmp.join("static/js"),
            &mut report,
        );
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(report.undefined_css_classes.len(), 1);
        assert!(report.undefined_css_classes.contains_key("missing-token"));
        assert!(!report.undefined_css_classes.contains_key("text-[10px]"));
        assert!(!report
            .undefined_css_classes
            .contains_key("js-modal-trigger"));
    }
}
