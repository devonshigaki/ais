use super::make_finding;
use super::RoundScanCtx;
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round139_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    if !ctx.pallets.contains(&PalletKind::FreshCredit) && !ctx.pallets.contains(&PalletKind::Core) {
        return;
    }

    let rule = "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001";

    if ctx.norm.ends_with("templates/shared/app_base.html")
        || ctx.norm.ends_with("static/css/v2-tokens.css")
        || ctx.norm.contains("r139_fc/app_base.html")
    {
        let green_fc_btn = ctx
            .raw
            .contains(".fc-btn--inc { background-color: var(--inc-green)")
            || ctx
                .raw
                .contains(".bg-green-500, .bg-green-600 { background-color: var(--inc-green)");
        let unhidden_toggle = (ctx.raw.contains(".toggle {")
            && !ctx.raw.contains(".toggle input {"))
            || (ctx.raw.contains(".switch {") && !ctx.raw.contains(".switch input {"));
        let missing_canvas_vp = !ctx.raw.contains(".fc-canvas-viewport");
        if green_fc_btn || unhidden_toggle || missing_canvas_vp {
            findings.push(make_finding(
                rule,
                Severity::High,
                "Canonical CSS must keep .fc-btn--inc monochrome, visually hide .toggle/.switch <input>, and define .fc-canvas-viewport",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r139_fc/agent-widget.js")
    {
        let green_btn_or_cta = ctx.raw.lines().any(|l| {
            (l.contains("fixed bottom-6 right-6")
                || l.contains("el('button'")
                || l.contains("el('a'"))
                && l.contains("bg-inc-green")
        });
        if green_btn_or_cta {
            findings.push(make_finding(
                rule,
                Severity::High,
                "agent-widget.js interactive buttons and FAB must use monochrome bg-foreground text-background instead of bg-inc-green",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if (ctx.norm.contains("apps/product/app/templates/") || ctx.norm.contains("r139_fc/"))
        && ctx.norm.ends_with(".html")
    {
        if ctx.raw.contains("h-[calc(100vh-3.5rem)]") {
            findings.push(make_finding(
                rule,
                Severity::High,
                "Templates must use compiled .fc-canvas-viewport instead of uncompiled h-[calc(100vh-3.5rem)]",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if ctx
            .raw
            .contains(".category-btn.active { background: var(--inc-green)")
            || ctx
                .raw
                .contains(".view-toggle-btn.active { background: var(--inc-green)")
        {
            findings.push(make_finding(
                rule,
                Severity::High,
                "Active filter/view toggle buttons must use monochrome hsl(var(--foreground)) instead of var(--inc-green)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        for (idx, line) in ctx.raw.lines().enumerate() {
            let l = line.trim();
            if (l.contains("<button") || l.contains("<a "))
                && (l.contains("bg-inc-green")
                    || l.contains("bg-green-500")
                    || l.contains("bg-green-600")
                    || l.contains("bg-emerald-500")
                    || l.contains("#22c55e"))
            {
                findings.push(make_finding(
                    rule,
                    Severity::High,
                    "Interactive buttons and CTA links must remain strictly monochrome without green fills",
                    ctx.file.to_path_buf(),
                    idx + 1,
                ));
                return;
            }
        }
    }
}
