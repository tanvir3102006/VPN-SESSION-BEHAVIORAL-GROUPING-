#!/usr/bin/env python3
"""VPN Session Behaviour Grouping — command-line entry point.

Examples
--------
  python run.py                                  # synthetic estate (4000 sessions) -> output/
  python run.py --sessions 10000 --seed 42
  python run.py --input data/my_sessions.csv     # real data (see README for schema)
  python run.py --noise 0.3 --k 6 --refine-silhouette 0.15
  python run.py --export-sample data/sample_sessions.csv
  python server.py                                # interactive dashboard with controls
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Make the project importable no matter which folder the command is run from.
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
os.chdir(_HERE)
if not (_HERE / "vpnsg" / "__init__.py").exists():
    sys.exit(
        "ERROR: the 'vpnsg' folder was not found next to this file.\n"
        f"  Looked in: {_HERE / 'vpnsg'}\n"
        "  Extract the whole zip so the layout is:\n"
        "    server.py, run.py, vpnsg/ (features.py, pipeline.py, ... templates/dashboard.html)\n"
        "  Do not copy the .py files out of the vpnsg folder."
    )

import argparse
import json
import sys
import time

import pandas as pd

from vpnsg.features import load_sessions
from vpnsg.generator import generate_sessions
from vpnsg.pipeline import run_assessment
from vpnsg.report import write_outputs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Group VPN sessions by negotiated parameters and behaviour.")
    ap.add_argument("--input", help="CSV of sessions (omit to use the synthetic generator)")
    ap.add_argument("--sessions", type=int, default=4000, help="synthetic sessions to generate")
    ap.add_argument("--noise", type=float, default=0.15, help="synthetic drift/misconfig rate")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--k", type=int, help="fix stage-1 k (overrides --k-min/--k-max)")
    ap.add_argument("--k-min", type=int, default=3)
    ap.add_argument("--k-max", type=int, default=16)
    ap.add_argument("--behaviour-weight", type=float, default=0.8)
    ap.add_argument("--min-group-size", type=int, default=None, help="default: max(10, 1%% of sessions)")
    ap.add_argument("--no-refine", action="store_true", help="disable stage-2 behavioural refinement")
    ap.add_argument("--refine-silhouette", type=float, default=0.25, help="min silhouette to accept a stage-2 split")
    ap.add_argument("--max-sub", type=int, default=4, help="max sub-groups per stage-2 split")
    ap.add_argument("--systemic-threshold", type=float, default=0.6, help="prevalence for a systemic weakness")
    ap.add_argument("--methods", default="kmeans,agglomerative", help="comma list: kmeans,agglomerative")
    ap.add_argument("--out", default="output")
    ap.add_argument("--export-sample", help="write a synthetic CSV to this path and exit")
    a = ap.parse_args(argv)

    if a.export_sample:
        generate_sessions(a.sessions, a.seed, a.noise).to_csv(a.export_sample, index=False)
        print(f"wrote {a.export_sample}")
        return 0

    t0 = time.time()
    if a.input:
        df = load_sessions(a.input)
        print(f"loaded {len(df)} sessions from {a.input}")
    else:
        df = generate_sessions(a.sessions, a.seed, a.noise)
        print(f"generated {len(df)} synthetic sessions")

    k_min, k_max = (a.k, a.k) if a.k else (a.k_min, a.k_max)
    res = run_assessment(df, k_min=k_min, k_max=k_max, seed=a.seed, behaviour_weight=a.behaviour_weight,
                         min_group_size=a.min_group_size, refine=not a.no_refine,
                         methods=tuple(m.strip() for m in a.methods.split(",") if m.strip()),
                         refine_silhouette=a.refine_silhouette, max_sub=a.max_sub,
                         systemic_threshold=a.systemic_threshold,
                         params={"source": "upload" if a.input else "synthetic", "upload_name": a.input,
                                 "noise": None if a.input else a.noise, "k_mode": "fixed" if a.k else "auto"})
    paths = write_outputs(res, a.out)

    m = res["metrics"]
    keys = ["n_groups", "silhouette", "purity", "coverage", "weak_session_coverage"]
    print(f"\n{'metric':<24}{'proposed':>12}{'baseline':>12}")
    for k in keys:
        print(f"{k:<24}{str(m['proposed'].get(k, '-')):>12}{str(m['baseline'].get(k, '-')):>12}")
    print(f"\nproposed method: {m['proposed']['method']}   ({time.time() - t0:.1f}s)")
    for name, p in paths.items():
        print(f"  {name:<10} {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
