"""Write all assessment outputs: CSV, JSON, Markdown report and the HTML dashboard."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

TEMPLATE = Path(__file__).parent / "templates" / "dashboard.html"


def _jsonable(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (pd.Timestamp,)):
        return o.isoformat()
    return str(o)


def _clean(obj):
    """Recursively convert numpy keys/values so json.dumps works."""
    if isinstance(obj, dict):
        return {str(k): _clean(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj


def dashboard_payload(result: dict, max_points: int = 6000, seed: int = 7) -> dict:
    s = result["sessions"]
    if len(s) > max_points:
        s = s.sample(max_points, random_state=seed)
    pos = s.index.to_numpy()  # positions of the plotted sessions (sessions has a RangeIndex)
    cols = ["session_id", "gateway", "vendor", "protocol", "cipher_suite", "group", "baseline_group",
            "risk_score", "risk_tier", "findings", "pc1", "pc2", "mfa", "pfs", "split_tunnel",
            "client_age_days", "duration_s"]
    cols = [c for c in cols if c in s.columns]
    pts = s[cols].copy()
    pts["pc1"], pts["pc2"] = pts["pc1"].round(3), pts["pc2"].round(3)
    pts["duration_s"] = pts["duration_s"].round(0)
    full = result["sessions"]
    meta = {
        "n_sessions": len(full),
        "period": [str(full["start_time"].min())[:10], str(full["start_time"].max())[:10]]
        if "start_time" in full else None,
    }
    return _clean({
        "meta": meta,
        "metrics": result["metrics"],
        "profiles": result["profiles"],
        "baseline_profiles": result["baseline_profiles"],
        "rules": result["rules"],
        "model_search": result["model_search"],
        "refinement": result["refinement"],
        "params": result.get("params", {}),
        "points": {c: pts[c].tolist() for c in pts.columns},
        "sweep": {str(k): {"labels": np.asarray(v["labels"])[pos].tolist(), "profiles": v["profiles"],
                           "metrics": v["metrics"], "method": v["method"]}
                  for k, v in result.get("sweep", {}).items()},
    })


def write_outputs(result: dict, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {}

    paths["sessions"] = out / "sessions_clustered.csv"
    result["sessions"].to_csv(paths["sessions"], index=False, encoding="utf-8")

    paths["profiles"] = out / "group_profiles.json"
    paths["profiles"].write_text(json.dumps(_clean(result["profiles"]), indent=2, default=_jsonable), encoding="utf-8")

    paths["metrics"] = out / "metrics.json"
    paths["metrics"].write_text(json.dumps(_clean({"metrics": result["metrics"],
                                                   "model_search": result["model_search"],
                                                   "refinement": result["refinement"]}),
                                           indent=2, default=_jsonable), encoding="utf-8")

    paths["report"] = out / "assessment_report.md"
    paths["report"].write_text(markdown_report(result), encoding="utf-8")

    payload = json.dumps(dashboard_payload(result), default=_jsonable, separators=(",", ":"))
    html = TEMPLATE.read_text(encoding="utf-8").replace("/*__DATA__*/null", payload)
    paths["dashboard"] = out / "dashboard.html"
    paths["dashboard"].write_text(html, encoding="utf-8")
    return paths


def markdown_report(result: dict) -> str:
    m = result["metrics"]
    p, b = m["proposed"], m["baseline"]
    rows = [("Groups", "n_groups"), ("Groups ≥ min size", "n_groups_ge_min"), ("Silhouette", "silhouette"),
            ("Purity (vs config class)", "purity"), ("Inverse purity", "inverse_purity"), ("NMI", "nmi"),
            ("ARI", "ari"), ("Coverage", "coverage"), ("Weak-session coverage", "weak_session_coverage"),
            ("Systemic groups", "systemic_groups")]
    lines = ["# VPN Session Behaviour Grouping – Assessment Report", "",
             f"Sessions: **{m['n_sessions']}** · Gateways: **{m['n_gateways']}** · "
             f"Sessions with ≥1 critical/high finding: **{m['n_weak_sessions']}** · "
             f"Min group size: {m['min_group_size']}", "",
             "## Metrics: proposed vs baseline", "",
             f"| Metric | Proposed ({p['method']}) | Baseline ({b['method']}) |", "|---|---:|---:|"]
    for label, key in rows:
        if key in p:
            lines.append(f"| {label} | {p[key]} | {b[key]} |")
    lines += ["", "## Session groups and weakness profiles", ""]
    rules = {r["id"]: r for r in result["rules"]}
    for g in result["profiles"]:
        lines.append(f"### G{g['group']} — {g['name']}")
        lines.append(f"- Sessions: {g['size']} ({g['share']:.1%}) · Mean risk: {g['mean_risk']} (**{g['tier']}**) · "
                     f"Gateways: {g['n_gateways']} · Distinct cipher strings: {g['distinct_cipher_strings']}")
        if g.get("traits"):
            lines.append("- Distinguishing traits: " + ", ".join(f"{t['direction']} {t['feature']} (z={t['z']})"
                                                               for t in g["traits"]))
        if g["systemic_findings"]:
            lines.append("- Systemic weaknesses (≥60% of sessions):")
            for rid in g["systemic_findings"]:
                lines.append(f"  - **{rid}** {rules[rid]['title']} — {g['prevalence'][rid]:.0%} "
                             f"→ {rules[rid]['remediation']}")
        else:
            lines.append("- No systemic weaknesses.")
        lines.append("")
    return "\n".join(lines)
