# VPN Session Behaviour Grouping for Security Assessment

**Problem.** Tunnel configurations are reviewed one at a time, so weak patterns that repeat across the estate are never seen.

**This project** groups VPN sessions by their negotiated parameters *and* their behaviour. It then builds a weakness profile for each group and reports silhouette, purity against known configuration classes, and coverage. It compares all of this with the mandatory baseline, which groups sessions by cipher-suite string. The output is a self-contained HTML assessment dashboard.

Pure Python (NumPy, pandas, scikit-learn). The dashboard is plain HTML/SVG/JS with no external libraries, so it opens offline in any browser. No Java or Swing.

## Change k on the dashboard

Open `output/dashboard.html`. Double-clicking it works, and so do VS Code Live Server and GitHub Pages; no Python is needed for this. Use **Explore results by number of groups (k)** at the top:

* **Choose k:** drag the slider, press − / +, or click a k tile (tiles show each k's silhouette; ★ marks the best). The groups table, heatmap, session map, KPIs, comparison chart and weakness profiles all switch instantly to exactly that many groups.
* You can also click a point on the **Model selection** chart to view that k.
* **Auto** returns to the full method: best k by silhouette plus stage-2 refinement.

Results for every k from 2 to 16 are computed when the dashboard is built, so the slider needs no server.

## Quick start

**Windows, easiest:** extract the zip, open the `vpn-session-grouping` folder and double-click **`start_dashboard.bat`**. It installs the requirements, starts the server and opens **http://localhost:8000**. Keep its window open while you use the dashboard.

**Keep the folder layout.** `server.py` must sit next to the `vpnsg/` folder, which contains `features.py`, `pipeline.py` and the other modules plus `templates/dashboard.html`. If the files are flattened into one folder you get `ModuleNotFoundError: No module named 'vpnsg'`.

**The controls only exist at http://localhost:8000.** `output/dashboard.html`, or the same file through VS Code Live Server on port 5500, is a read-only snapshot of the last run.

Manual start:

```bash
pip install -r requirements.txt
python server.py                    # interactive dashboard -> http://localhost:8000
```

`server.py` uses only Python's standard library (no Flask). It runs the assessment once with the default settings and opens the dashboard with a **Run settings** panel at the top:

| Control | What it changes |
|---|---|
| Data source | Synthetic estate, or **Upload CSV** (your own sessions) |
| Sessions, Noise, Seed | Size of the synthetic estate, drift/misconfiguration rate (0–0.6), random seed |
| Number of groups k | **Auto**: search a k range and keep the best silhouette; **Fixed k**: use exactly that k |
| Algorithms | k-means and/or Ward agglomerative |
| Stage-2 refinement | On/off, **refinement silhouette threshold** (a split is kept only if its silhouette is at least this), max sub-groups per split |
| Systemic prevalence threshold | Share of a group's sessions that must have a weakness for it to count as systemic |
| Behaviour feature weight | 0 = group on negotiated parameters only |
| Minimum group size | Used for coverage and refinement (0 = automatic) |

Click **Run assessment**. The whole dashboard updates in place, and a **Run history** table keeps every run's settings and metrics side by side so you can compare them. Each run also rewrites `output/`, and the download links in the panel fetch those files.

Use `python server.py --port 9000` for another port, or `--no-browser` to stop it opening a browser tab. Opening `output/dashboard.html` directly (or through VS Code Live Server) shows a static snapshot without the controls.

Command line and tests:

```bash
python run.py                       # 4,000 synthetic sessions -> output/
python run.py --noise 0.3 --k 6 --refine-silhouette 0.15 --systemic-threshold 0.7
python -m pytest -q tests           # 11 tests
```

Other runs:

```bash
python run.py --input data/sample_sessions.csv      # your own CSV (schema below)
python run.py --sessions 10000 --seed 42 --out out42
python run.py --no-refine                           # stage-1 only (ablation)
python run.py --k-min 5 --k-max 12 --methods kmeans # custom k search range / algorithm
python run.py --export-sample data/my_sample.csv    # write a synthetic CSV
```

## Results (default run: 4,000 sessions, 12 gateways, 4 vendors)

| Metric | Proposed (Ward k=8 + behavioural refinement) | Baseline (cipher-suite string) |
|---|---:|---:|
| Groups | 12 | 55 (15 singletons) |
| **Silhouette** | **0.475** | −0.011 |
| **Purity** vs config class | **0.982** | 0.852 |
| Inverse purity (fragmentation) | 0.832 | 0.328 |
| NMI / ARI | 0.920 / 0.853 | 0.649 / 0.355 |
| **Coverage** | **97.9%** | 25.6% |
| Weak-session coverage | 87.5% | 68.4% |

With seed 42 and 10,000 sessions: silhouette 0.455 vs −0.017, purity 0.981 vs 0.857, coverage 98.6% vs 24.7%.

Why the baseline loses:
1. **Fragmentation.** One configuration logged by Cisco, Fortinet, Palo Alto and strongSwan becomes 4+ different strings. For example, the IKEv1 aggressive-mode PSK pattern is spread across 13 strings, so it gets 13 separate reviews.
2. **Merging.** Healthy IKEv2 sessions and IKEv2 sessions *on the same cipher suite* with no PFS, multi-day SAs, no MFA and stale clients share one string. The weak pattern is averaged away (those strings show as "Medium").

Baseline purity still looks fairly high (0.85) because many small groups are trivially pure. That is why inverse purity, NMI/ARI and coverage are reported alongside it.

## How it works

```
sessions.csv ─► features.py ─► clustering.py ──────────► weakness.py ─► metrics.py ─► report.py
               (vendor-neutral  stage 1: k-means / Ward     (15 rules,      silhouette    dashboard.html
                strengths +     over k, best silhouette      risk score,     purity        report.md
                behaviour)      stage 2: split a group if    group profiles) coverage      CSV / JSON
                                silhouette ≥ 0.25
               baseline: one group per cipher_suite string ─┘
```

* **Features** (`vpnsg/features.py`):
  * Negotiated parameters are turned into strengths from 0 to 1: cipher, integrity, DH group, auth method, TLS version, certificate key size, plus AEAD, PFS, aggressive mode and protocol.
  * Behaviour features: MFA, split tunnel, DPD, log SA lifetimes, duration, rekey and renegotiation rate, traffic volume, upload ratio, failed authentication attempts, client age.
  * Everything is standardised. Behaviour features are weighted 0.8 (`--behaviour-weight`).
* **Grouping** (`vpnsg/clustering.py`):
  * Stage 1 searches k = 3–16 with k-means and Ward and keeps the result with the best silhouette.
  * Stage 2 splits a stage-1 group into 2–4 sub-groups only if the split's silhouette is ≥ 0.25 and every sub-group has at least the minimum number of sessions. This stage is what exposes the stale no-PFS pattern hidden inside the modern IKEv2 group.
* **Weakness profile** (`vpnsg/weakness.py`):
  * 15 rules (W01–W15), for example 3DES, DH group 2/5, SHA-1, no PFS, aggressive mode, PSK, TLS 1.0/1.1, RSA < 2048, long SA lifetimes, no MFA, split tunnel without MFA, stale client, failed authentication, renegotiation, DPD off.
  * Each group gets the prevalence of every rule, its systemic findings (≥ 60% prevalence), mean risk and tier, dominant parameters, behaviour medians, distinguishing traits (z-scores), gateways and vendors, the cipher strings it covers, and remediation advice.
* **Metrics** (`vpnsg/metrics.py`):
  * *Coverage* is the share of sessions that sit in a group of at least the minimum size (default 1% of sessions, minimum 10) **and** have a sample silhouette ≥ 0.
  * *Weak-session coverage* is the share of sessions with a critical or high finding that fall in a group where that weakness is systemic.

## Dashboard (`output/dashboard.html`)

* **KPI tiles** compare each metric with the baseline.
* **Paired-bar chart** of proposed vs baseline metrics, with a table view.
* **Model-selection curve** shows silhouette by k for both algorithms.
* **Group × weakness heatmap**, filterable by risk tier and searchable. Click a row to select a group.
* **PCA session map** highlights the selected group. Hover a point for session detail.
* **Group detail panel** shows systemic findings with remediation, dominant parameters, behaviour, the cipher strings the baseline would split the group into, the config-class mix and the gateways.
* **Systemic patterns table** lists, per weakness, the sessions affected, the groups where it is systemic, how many gateways it spans, and the fix.
* **Baseline table** lists each cipher string with the proposed groups it maps to.
* Light and dark themes are supported, following the OS setting, with a toggle.

## Input schema (real data)

One row per session. Required columns:

| column | example |
|---|---|
| session_id, gateway | `S000123`, `gw-mum-01` |
| protocol | `IKEv1` / `IKEv2` / `TLS-VPN` / `WireGuard` |
| mode | `main` / `aggressive` / `n/a` |
| encryption | `AES-256-GCM`, `AES-128-CBC`, `3DES-CBC`, `CHACHA20-POLY1305` … |
| integrity | `AEAD`, `SHA1`, `SHA256`, `SHA384`, `MD5` |
| dh_group | IKE group number (`2`, `14`, `19`…; `0` = none, `31` = X25519) |
| auth_method | `PSK`, `PSK+XAUTH`, `PASSWORD`, `RSA-CERT`, `ECDSA-CERT`, `SAML+CERT`, `X25519-KEY` |
| cert_key_bits, tls_version | `2048`, `TLS1.2` / `n/a` |
| pfs, mfa, split_tunnel, dpd | `True` / `False` |
| ike_lifetime_s, ipsec_lifetime_s, duration_s | seconds |
| bytes_in, bytes_out, rekey_count, renegotiations, failed_auth_attempts, client_age_days | numbers |
| cipher_suite | the raw string as logged by the gateway (used by the baseline) |

Optional columns are `config_class` (ground truth; purity, NMI and ARI are only reported when it is present), `vendor`, `user`, `start_time` and `prf`. Unknown parameter values fall back to a neutral strength of 0.5.

## Project layout

```
start_dashboard.bat       Windows double-click launcher (start_dashboard.sh for macOS/Linux)
server.py                 interactive dashboard server (stdlib only)
run.py                    CLI
vpnsg/generator.py        synthetic estate: 9 config classes, 12 gateways, 4 vendor notations, drift noise
vpnsg/features.py         CSV loading, validation, feature engineering
vpnsg/clustering.py       proposed 2-stage clustering + cipher-string baseline
vpnsg/weakness.py         rules, risk score, group weakness profiles
vpnsg/metrics.py          silhouette, purity, inverse purity, NMI/ARI, coverage
vpnsg/pipeline.py         end-to-end assessment
vpnsg/report.py           CSV / JSON / Markdown / dashboard writer
vpnsg/templates/dashboard.html
tests/test_pipeline.py
data/sample_sessions.csv  4,000 synthetic sessions
output/                   generated results
```

## Notes and limits

* The bundled data is **synthetic**. Classes are designed to overlap: shared cipher suites, 15% drift noise, and mixed PFS/MFA within classes. Expect lower absolute scores on real estates. The comparison with the baseline is the point.
* Every threshold is adjustable in the dashboard and on the command line. Risk tiers are set in `vpnsg/weakness.py`.
* Ward clustering is skipped above 8,000 sessions (it uses O(n²) memory). k-means alone handles large estates.
