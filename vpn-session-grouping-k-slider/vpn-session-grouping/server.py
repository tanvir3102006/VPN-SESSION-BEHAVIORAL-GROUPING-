#!/usr/bin/env python3
"""Interactive assessment server (Python standard library only, no Flask needed).

    python server.py            ->  open http://localhost:8000
    python server.py --port 9000

The dashboard gets a control panel: change noise, sessions, seed, k (auto range or fixed),
algorithms, refinement silhouette threshold, systemic threshold, behaviour weight, min group size,
or upload your own CSV, then re-run. Every run also rewrites output/ (CSV, JSON, report, dashboard).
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
import io
import json
import threading
import time
import traceback
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pandas as pd

from vpnsg.features import load_sessions
from vpnsg.generator import generate_sessions
from vpnsg.pipeline import run_assessment
from vpnsg.report import TEMPLATE, _jsonable, dashboard_payload, write_outputs

ROOT = Path(__file__).parent
OUT = ROOT / "output"

DEFAULTS = {
    "source": "synthetic",      # synthetic | upload
    "sessions": 4000, "noise": 0.15, "seed": 7,
    "k_mode": "auto",           # auto | fixed
    "k": 8, "k_min": 3, "k_max": 16,
    "methods": ["kmeans", "agglomerative"],
    "refine": True, "refine_silhouette": 0.25, "max_sub": 4,
    "behaviour_weight": 0.8, "min_group_size": 0, "systemic_threshold": 0.6,
}
LIMITS = {  # name: (type, min, max)
    "sessions": (int, 200, 20000), "noise": (float, 0.0, 0.6), "seed": (int, 0, 10**6),
    "k": (int, 2, 40), "k_min": (int, 2, 40), "k_max": (int, 2, 40),
    "refine_silhouette": (float, 0.0, 0.9), "max_sub": (int, 2, 8),
    "behaviour_weight": (float, 0.0, 3.0), "min_group_size": (int, 0, 5000),
    "systemic_threshold": (float, 0.1, 1.0),
}

STATE = {"upload": None, "upload_name": None, "payload": None, "lock": threading.Lock(), "cache": {}}


def clean_params(raw: dict) -> dict:
    p = dict(DEFAULTS)
    for k, v in (raw or {}).items():
        if k not in DEFAULTS:
            continue
        if k in LIMITS:
            typ, lo, hi = LIMITS[k]
            try:
                v = typ(float(v))
            except (TypeError, ValueError):
                raise ValueError(f"'{k}' must be a number")
            if not lo <= v <= hi:
                raise ValueError(f"'{k}' must be between {lo} and {hi}")
        elif k == "refine":
            v = bool(v)
        elif k == "methods":
            v = [m for m in v if m in ("kmeans", "agglomerative")]
            if not v:
                raise ValueError("Select at least one clustering algorithm")
        elif k in ("source", "k_mode"):
            v = str(v)
        p[k] = v
    if p["k_mode"] == "fixed":
        p["k_min"] = p["k_max"] = p["k"]
    elif p["k_min"] > p["k_max"]:
        raise ValueError("k min must be ≤ k max")
    return p


def get_data(p: dict) -> pd.DataFrame:
    if p["source"] == "upload":
        if STATE["upload"] is None:
            raise ValueError("No CSV uploaded yet")
        return STATE["upload"]
    key = (p["sessions"], p["seed"], round(p["noise"], 4))
    if key not in STATE["cache"]:
        STATE["cache"] = {key: generate_sessions(p["sessions"], p["seed"], p["noise"])}  # keep one
    return STATE["cache"][key]


def run(p: dict) -> dict:
    df = get_data(p)
    if "agglomerative" in p["methods"] and len(df) > 8000 and p["methods"] == ["agglomerative"]:
        raise ValueError("Agglomerative alone is limited to 8,000 sessions; add k-means")
    t0 = time.time()
    res = run_assessment(
        df, k_min=p["k_min"], k_max=p["k_max"], seed=p["seed"], behaviour_weight=p["behaviour_weight"],
        min_group_size=p["min_group_size"] or None, refine=p["refine"], methods=tuple(p["methods"]),
        refine_silhouette=p["refine_silhouette"], max_sub=p["max_sub"],
        systemic_threshold=p["systemic_threshold"],
        params={"source": p["source"], "sessions": len(df), "noise": p["noise"] if p["source"] == "synthetic" else None,
                "k_mode": p["k_mode"], "upload_name": STATE["upload_name"] if p["source"] == "upload" else None})
    res["params"]["runtime_s"] = round(time.time() - t0, 1)
    write_outputs(res, OUT)
    payload = dashboard_payload(res)
    STATE["payload"] = payload
    return payload


def render_page() -> str:
    if STATE["payload"] is None:
        run(dict(DEFAULTS))
    data = json.dumps(STATE["payload"], default=_jsonable, separators=(",", ":"))
    return (TEMPLATE.read_text(encoding="utf-8")
            .replace("/*__DATA__*/null", data)
            .replace("/*__LIVE__*/false", json.dumps({"defaults": DEFAULTS, "limits": {k: v[1:] for k, v in LIMITS.items()}})))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, default=_jsonable, separators=(",", ":")))

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html", "/dashboard"):
            with STATE["lock"]:
                return self._send(200, render_page(), "text/html")
        if path == "/api/defaults":
            return self._json(200, {"defaults": DEFAULTS, "limits": LIMITS})
        if path.startswith("/files/"):
            f = (OUT / path[len("/files/"):]).resolve()
            if f.parent != OUT.resolve() or not f.is_file():
                return self._json(404, {"error": "not found"})
            ctype = {"html": "text/html", "json": "application/json", "csv": "text/csv", "md": "text/markdown"}.get(f.suffix[1:], "application/octet-stream")
            return self._send(200, f.read_bytes(), ctype)
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        if length > 200 * 1024 * 1024:
            return self._json(413, {"error": "Upload too large (200 MB max)"})
        body = self.rfile.read(length)
        try:
            if path == "/api/run":
                p = clean_params(json.loads(body or b"{}"))
                with STATE["lock"]:
                    return self._json(200, run(p))
            if path == "/api/upload":
                name = self.headers.get("X-Filename", "upload.csv")
                df = load_sessions(io.StringIO(body.decode("utf-8-sig")))
                if len(df) < 50:
                    raise ValueError("Need at least 50 sessions")
                STATE["upload"], STATE["upload_name"] = df, name
                return self._json(200, {"ok": True, "rows": len(df), "name": name,
                                        "has_ground_truth": "config_class" in df.columns})
            return self._json(404, {"error": "not found"})
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # pragma: no cover
            traceback.print_exc()
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    print("Running the initial assessment with default settings...")
    run(dict(DEFAULTS))
    url = f"http://{'localhost' if a.host in ('127.0.0.1', '0.0.0.0') else a.host}:{a.port}"
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"\nDashboard: {url}   (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
