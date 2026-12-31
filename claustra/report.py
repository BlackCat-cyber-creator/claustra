"""Text, JSON and self-contained HTML reports for claustra."""

from __future__ import annotations

import html
import json

from . import __version__
from .scanner import SEVERITY_ORDER, Finding, TargetResult, build_json_report, summarize

SEVERITY_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.check, f.origin or ""))


def render_json(results: list[TargetResult], generated_at: str) -> str:
    return json.dumps(build_json_report(results, generated_at, __version__), indent=2, ensure_ascii=False)


def _header_summary(evidence: dict) -> str:
    headers = (evidence or {}).get("response_headers", {})
    parts: list[str] = []
    for name, label in (
        ("access-control-allow-origin", "ACAO"),
        ("access-control-allow-credentials", "ACAC"),
        ("access-control-allow-methods", "ACAM"),
        ("access-control-allow-headers", "ACAH"),
        ("vary", "Vary"),
    ):
        values = headers.get(name) or []
        if values:
            parts.append(f"{label}: {'; '.join(values)}")
    return " | ".join(parts) or "no CORS headers"


def render_text(results: list[TargetResult], generated_at: str) -> str:
    summary = summarize(results)
    lines: list[str] = [
        f"Claustra {__version__} | CORS policy audit",
        f"Generated: {generated_at}",
        "",
    ]
    for result in results:
        if result.error:
            lines.append(f"Target: {result.url}")
            lines.append(f"  ERROR  {result.error}")
            lines.append("")
            continue
        status = f"HTTP {result.status}" if result.status is not None else "no response"
        lines.append(f"Target: {result.url} ({status}, {result.probes} probes)")
        if not result.findings:
            lines.append("  OK     no CORS issues found in the probes")
        for finding in _sorted_findings(result.findings):
            label = SEVERITY_LABEL.get(finding.severity, finding.severity.upper())
            lines.append(f"  {label:<6} {finding.check:<22} {finding.title}")
            origin = finding.origin if finding.origin is not None else "-"
            lines.append(f"         origin: {origin} | {_header_summary(finding.evidence)}")
            if len(finding.evidence.get("origins", [])) > 1:
                lines.append(f"         matched origins: {', '.join(finding.evidence['origins'])}")
        lines.append("")
    lines.append(
        "Summary: {high} high, {medium} medium, {low} low, {info} info across {reachable}/{targets} "
        "reachable target(s)".format(**summary)
    )
    return "\n".join(lines) + "\n"


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _severity_chip(severity: str) -> str:
    label = SEVERITY_LABEL.get(severity, severity.upper())
    return f'<span class="chip sev-{_esc(severity)}">{_esc(label)}</span>'


def _evidence_rows(finding: Finding) -> str:
    evidence = finding.evidence or {}
    request = evidence.get("request", {})
    response_headers = evidence.get("response_headers", {})
    rows: list[tuple[str, str]] = [
        ("Origin sent", _esc(request.get("origin", finding.origin or "-"))),
        ("Request", _esc(f"{request.get('method', 'GET')} -> HTTP {evidence.get('status', '-')}")),
    ]
    for name, label in (
        ("access-control-allow-origin", "Access-Control-Allow-Origin"),
        ("access-control-allow-credentials", "Access-Control-Allow-Credentials"),
        ("access-control-allow-methods", "Access-Control-Allow-Methods"),
        ("access-control-allow-headers", "Access-Control-Allow-Headers"),
        ("vary", "Vary"),
    ):
        values = response_headers.get(name) or []
        if values:
            rows.append((label, _esc("; ".join(values))))
    matched = evidence.get("origins") or []
    if len(matched) > 1:
        rows.append(("Matched origins", _esc(", ".join(matched))))
    body = "".join(f"<tr><th>{label}</th><td>{value}</td></tr>" for label, value in rows)
    return f'<table class="evidence"><tbody>{body}</tbody></table>'


def _finding_html(finding: Finding, index: int) -> str:
    refs = "".join(
        f'<a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">{_esc(url.split("//", 1)[-1].split("/", 1)[0])}</a>'
        for url in finding.references
    )
    search_text = _esc(f"{finding.check} {finding.title} {finding.detail} {finding.origin or ''}".lower())
    return f"""
      <article class="finding" data-severity="{_esc(finding.severity)}" data-search="{search_text}">
        <header class="finding-head">
          {_severity_chip(finding.severity)}
          <span class="check-id">{_esc(finding.check)}</span>
          <h3>{_esc(finding.title)}</h3>
          <span class="finding-index">#{index}</span>
        </header>
        <p class="detail">{_esc(finding.detail)}</p>
        {_evidence_rows(finding)}
        <div class="fix">
          <span class="fix-label">Fix</span>
          <p>{_esc(finding.fix)}</p>
        </div>
        <footer class="refs">References: {refs}</footer>
      </article>"""


def _target_html(result: TargetResult) -> str:
    findings = _sorted_findings(result.findings)
    counts = {name: 0 for name in ("high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    count_badges = " ".join(
        f'<span class="mini sev-{name}">{counts[name]} {name}</span>'
        for name in ("high", "medium", "low", "info")
        if counts[name]
    )
    if result.error:
        body = f'<div class="empty error"><strong>Request failed:</strong> {_esc(result.error)}</div>'
    elif not findings:
        body = '<div class="empty">No CORS issues found in the probes.</div>'
    else:
        body = "".join(_finding_html(f, i + 1) for i, f in enumerate(findings))
    status = f"HTTP {result.status}" if result.status is not None else "no response"
    return f"""
    <section class="target">
      <div class="target-head">
        <h2>{_esc(result.url)}</h2>
        <div class="target-meta"><span class="pill">{_esc(status)}</span><span class="pill">{result.probes} probes</span>{count_badges}</div>
      </div>
      {body}
    </section>"""


def render_html(
    results: list[TargetResult],
    generated_at: str,
    *,
    note: str | None = None,
) -> str:
    summary = summarize(results)
    total_findings = summary["high"] + summary["medium"] + summary["low"] + summary["info"]
    cards = "".join(
        f'<div class="stat sev-{name}"><span class="stat-num">{summary[name]}</span>'
        f'<span class="stat-label">{name}</span></div>'
        for name in ("high", "medium", "low", "info")
    )
    note_html = f'<div class="note">{_esc(note)}</div>' if note else ""
    targets_html = "".join(_target_html(r) for r in results)
    first_name = results[0].url if results else "CORS audit"
    filter_buttons = "".join(
        f'<button type="button" data-filter="{name}" class="filter-btn{" active" if name == "all" else ""}">'
        f'{label}</button>'
        for name, label in (
            ("all", f"All {total_findings}"),
            ("high", f"High {summary['high']}"),
            ("medium", f"Medium {summary['medium']}"),
            ("low", f"Low {summary['low']}"),
            ("info", f"Info {summary['info']}"),
        )
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Claustra report: {_esc(first_name)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0b0f14; --panel: #111820; --panel-2: #0e141b; --line: #1f2a37;
    --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
    --high: #f85149; --medium: #d29922; --low: #3fb950; --info: #8b949e;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 28px 20px 64px; }}
  .brand {{ display: flex; align-items: center; gap: 12px; margin-bottom: 6px; }}
  .brand svg {{ width: 34px; height: 34px; flex: none; }}
  .brand h1 {{ margin: 0; font-size: 22px; letter-spacing: 0.2px; }}
  .sub {{ color: var(--muted); margin: 0 0 18px; }}
  .note {{ border: 1px solid #2d4a6b; background: #0f1d2e; color: #c9e2ff; padding: 10px 14px;
    border-radius: 10px; margin: 0 0 18px; }}
  .stats {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 18px 0; }}
  .stat {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px;
    display: flex; flex-direction: column; gap: 2px; border-top: 3px solid var(--line); }}
  .stat.sev-high {{ border-top-color: var(--high); }}
  .stat.sev-medium {{ border-top-color: var(--medium); }}
  .stat.sev-low {{ border-top-color: var(--low); }}
  .stat.sev-info {{ border-top-color: var(--info); }}
  .stat-num {{ font-size: 28px; font-weight: 700; line-height: 1.1; }}
  .stat-label {{ color: var(--muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.8px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin: 22px 0 8px;
    position: sticky; top: 0; background: linear-gradient(var(--bg) 80%, transparent); padding: 12px 0; z-index: 5; }}
  .filter-btn {{ background: var(--panel); color: var(--text); border: 1px solid var(--line);
    border-radius: 999px; padding: 7px 13px; font: inherit; font-size: 13px; cursor: pointer; }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
  #search {{ flex: 1; min-width: 200px; background: var(--panel); color: var(--text);
    border: 1px solid var(--line); border-radius: 999px; padding: 8px 14px; font: inherit; }}
  #visible-count {{ color: var(--muted); font-size: 13px; }}
  .target {{ margin: 26px 0 0; }}
  .target-head {{ display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: baseline;
    border-bottom: 1px solid var(--line); padding-bottom: 10px; margin-bottom: 14px; }}
  .target-head h2 {{ margin: 0; font: 600 17px/1.3 var(--mono); word-break: break-all; }}
  .target-meta {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
  .pill {{ background: var(--panel); border: 1px solid var(--line); border-radius: 999px;
    padding: 2px 9px; font-size: 12px; color: var(--muted); }}
  .mini {{ border-radius: 999px; padding: 2px 9px; font-size: 12px; border: 1px solid var(--line); }}
  .mini.sev-high {{ color: var(--high); }} .mini.sev-medium {{ color: var(--medium); }}
  .mini.sev-low {{ color: var(--low); }} .mini.sev-info {{ color: var(--info); }}
  .finding {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
    padding: 16px 18px; margin: 0 0 14px; }}
  .finding.hidden {{ display: none; }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; }}
  .finding-head h3 {{ margin: 0; font-size: 16px; flex: 1; min-width: 200px; }}
  .finding-index {{ color: var(--muted); font: 12px var(--mono); }}
  .chip {{ border-radius: 6px; padding: 2px 8px; font: 700 11px/1.5 var(--mono); letter-spacing: 0.6px; color: #0b0f14; }}
  .chip.sev-high {{ background: var(--high); }} .chip.sev-medium {{ background: var(--medium); }}
  .chip.sev-low {{ background: var(--low); }} .chip.sev-info {{ background: var(--info); }}
  .check-id {{ font: 12px var(--mono); color: var(--muted); background: var(--panel-2);
    border: 1px solid var(--line); border-radius: 6px; padding: 2px 7px; }}
  .detail {{ margin: 10px 0 12px; color: #c9d1d9; }}
  table.evidence {{ width: 100%; border-collapse: collapse; margin: 0 0 12px; font: 13px/1.5 var(--mono); }}
  table.evidence th {{ text-align: left; vertical-align: top; color: var(--muted); font-weight: 500;
    width: 230px; padding: 5px 10px 5px 0; border-top: 1px solid var(--line); }}
  table.evidence td {{ padding: 5px 0; border-top: 1px solid var(--line); word-break: break-word; }}
  .fix {{ background: var(--panel-2); border: 1px solid var(--line); border-left: 3px solid var(--accent);
    border-radius: 8px; padding: 10px 12px; }}
  .fix-label {{ display: block; font-size: 11px; letter-spacing: 0.8px; text-transform: uppercase; color: var(--accent); }}
  .fix p {{ margin: 4px 0 0; }}
  .refs {{ margin-top: 10px; color: var(--muted); font-size: 13px; }}
  .refs a {{ color: var(--accent); text-decoration: none; margin-right: 12px; }}
  .refs a:hover {{ text-decoration: underline; }}
  .empty {{ background: var(--panel); border: 1px dashed var(--line); border-radius: 10px;
    padding: 14px 16px; color: var(--muted); }}
  .empty.error {{ border-color: var(--high); color: #ffb4ae; }}
  footer.page {{ margin-top: 40px; color: var(--muted); font-size: 13px; border-top: 1px solid var(--line); padding-top: 14px; }}
  @media (max-width: 640px) {{
    .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    table.evidence th {{ width: auto; display: block; border-top: 1px solid var(--line); }}
    table.evidence td {{ display: block; border-top: 0; padding-top: 0; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <svg viewBox="0 0 64 64" role="img" aria-label="claustra logo">
      <rect width="64" height="64" rx="14" fill="#111820"/>
      <circle cx="28" cy="28" r="15" fill="none" stroke="#58a6ff" stroke-width="4"/>
      <line x1="39" y1="39" x2="52" y2="52" stroke="#58a6ff" stroke-width="5" stroke-linecap="round"/>
      <path d="M20 24h16M20 30h11" stroke="#8b949e" stroke-width="3" stroke-linecap="round"/>
    </svg>
    <h1>Claustra report</h1>
  </div>
  <p class="sub">CORS policy audit &middot; generated {_esc(generated_at)} &middot; {summary['targets']} target(s), {sum(r.probes for r in results)} probe(s)</p>
  {note_html}
  <div class="stats">{cards}</div>
  <div class="toolbar">
    {filter_buttons}
    <input id="search" type="search" placeholder="Filter findings by check, origin, or text" aria-label="Filter findings">
    <span id="visible-count"></span>
  </div>
  {targets_html}
  <footer class="page">
    Generated locally by Claustra {_esc(__version__)}. This report is static and makes no network requests.
    Use Claustra only on origins you own or have written permission to test.
  </footer>
</div>
<script>
(function () {{
  var buttons = Array.prototype.slice.call(document.querySelectorAll(".filter-btn"));
  var search = document.getElementById("search");
  var counter = document.getElementById("visible-count");
  var findings = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  var active = "all";
  function apply() {{
    var query = (search.value || "").trim().toLowerCase();
    var shown = 0;
    findings.forEach(function (el) {{
      var sev = el.getAttribute("data-severity");
      var text = el.getAttribute("data-search") || "";
      var ok = (active === "all" || sev === active) && (!query || text.indexOf(query) !== -1);
      el.classList.toggle("hidden", !ok);
      if (ok) shown += 1;
    }});
    counter.textContent = "Showing " + shown + " of " + findings.length + " findings";
  }}
  buttons.forEach(function (btn) {{
    btn.addEventListener("click", function () {{
      active = btn.getAttribute("data-filter");
      buttons.forEach(function (b) {{ b.classList.toggle("active", b === btn); }});
      apply();
    }});
  }});
  search.addEventListener("input", apply);
  apply();
}})();
</script>
</body>
</html>
"""
