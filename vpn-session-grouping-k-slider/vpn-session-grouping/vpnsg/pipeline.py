"""End-to-end assessment pipeline."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA

from .clustering import baseline_cipher_grouping, behavioural_clustering, refine_by_behaviour
from .features import build_features, scale_features
from .metrics import evaluate_grouping
from .weakness import RULES, evaluate, group_profiles, tier


def run_assessment(df: pd.DataFrame, k_min: int = 3, k_max: int = 16, seed: int = 7,
                   behaviour_weight: float = 0.8, min_group_size: int | None = None,
                   refine: bool = True, methods: tuple = ("kmeans", "agglomerative"),
                   refine_silhouette: float = 0.25, max_sub: int = 4,
                   systemic_threshold: float = 0.6, params: dict | None = None,
                   sweep_range: tuple[int, int] | None = (2, 16)) -> dict:
    """Run the full assessment. `k_min == k_max` fixes k; otherwise k is chosen by silhouette."""
    df = df.reset_index(drop=True).copy()
    k_min = max(2, int(k_min))
    k_max = max(k_min, min(int(k_max), len(df) - 1))
    min_group_size = min_group_size or max(10, int(0.01 * len(df)))
    feat = build_features(df)
    X = scale_features(feat, behaviour_weight)
    findings = evaluate(df)
    weak_mask = (findings[[r.id for r in RULES if r.severity in ("critical", "high")]].any(axis=1)).values
    truth = df["config_class"].values if "config_class" in df.columns else None

    # Proposed method
    # Stage 1: families on negotiated params + behaviour; Stage 2: behavioural refinement.
    res = behavioural_clustering(X, k_min=k_min, k_max=k_max, seed=seed, methods=tuple(methods))
    stage1_k = res.k
    if refine:
        res.labels, refine_log = refine_by_behaviour(X, res.labels, min_group_size, seed=seed,
                                                       min_silhouette=refine_silhouette, max_sub=max_sub)
    else:
        refine_log = []
    prof = group_profiles(df, findings, res.labels, systemic_threshold=systemic_threshold)
    m_prop = evaluate_grouping(X, res.labels, truth, weak_mask, prof, min_group_size, seed=seed)
    m_prop.update(method=f"{res.method} k={stage1_k} + behavioural refinement" if refine_log
                  else f"{res.method} k={stage1_k}")

    # Mandatory baseline: cipher-suite string grouping
    base = baseline_cipher_grouping(df)
    prof_b = group_profiles(df, findings, base, systemic_threshold=systemic_threshold)
    m_base = evaluate_grouping(X, base, truth, weak_mask, prof_b, min_group_size, seed=seed)
    m_base.update(method="cipher-suite string")

    _add_traits(prof, feat, res.labels)

    # k explorer: results for exactly k groups (stage 1 only, no refinement) for every k in sweep_range.
    sweep = {}
    if sweep_range:
        lo, hi = max(2, sweep_range[0]), min(sweep_range[1], len(df) - 1)
        missing = [k for k in range(lo, hi + 1) if k not in res.by_k]
        extra = {}
        for k in missing:
            r = behavioural_clustering(X, k_min=k, k_max=k, seed=seed, methods=tuple(methods))
            extra[k] = r.by_k[k]
        for k in range(lo, hi + 1):
            meth, sil_k, lab_k = res.by_k.get(k) or extra[k]
            prof_k = group_profiles(df, findings, lab_k, systemic_threshold=systemic_threshold)
            _add_traits(prof_k, feat, lab_k)
            m_k = evaluate_grouping(X, lab_k, truth, weak_mask, prof_k, min_group_size, seed=seed, sil_sample=2000)
            m_k.update(method=f"{meth} k={k} (exactly {k} groups, no refinement)")
            sweep[k] = {"labels": lab_k, "profiles": prof_k, "metrics": m_k, "method": meth,
                        "silhouette": round(float(sil_k), 4)}

    # 2-D projection for the dashboard
    xy = PCA(n_components=2, random_state=seed).fit_transform(X)

    sessions = df.copy()
    sessions["group"] = res.labels
    sessions["baseline_group"] = base
    sessions["risk_score"] = findings["risk_score"].values
    sessions["risk_tier"] = [tier(s) for s in sessions["risk_score"]]
    sessions["findings"] = [",".join(r.id for r in RULES if findings.at[i, r.id]) for i in findings.index]
    sessions["pc1"], sessions["pc2"] = xy[:, 0], xy[:, 1]

    return {
        "sessions": sessions,
        "profiles": prof,
        "baseline_profiles": prof_b,
        "metrics": {"proposed": m_prop, "baseline": m_base, "min_group_size": min_group_size,
                    "n_sessions": len(df), "n_weak_sessions": int(weak_mask.sum()),
                    "n_gateways": int(df["gateway"].nunique()),
                    "has_ground_truth": truth is not None},
        "model_search": res.search,
        "refinement": refine_log,
        "sweep": sweep,
        "params": {**(params or {}), "k_min": k_min, "k_max": k_max, "seed": seed,
                   "behaviour_weight": behaviour_weight, "min_group_size": min_group_size, "refine": refine,
                   "methods": list(methods), "refine_silhouette": refine_silhouette, "max_sub": max_sub,
                   "systemic_threshold": systemic_threshold},
        "rules": [{"id": r.id, "title": r.title, "category": r.category, "severity": r.severity,
                   "remediation": r.remediation} for r in RULES],
    }


TRAIT_LABELS = {
    "enc_strength": "cipher strength", "integ_strength": "integrity strength", "dh_strength": "DH strength",
    "auth_strength": "auth strength", "tls_strength": "TLS version", "cert_strength": "cert key strength",
    "aead": "AEAD usage", "pfs": "PFS", "aggressive": "aggressive mode", "mfa": "MFA",
    "split_tunnel": "split tunnelling", "dpd": "DPD", "log_ike_life": "IKE SA lifetime",
    "log_ipsec_life": "child SA lifetime", "log_duration": "session duration", "rekeys_per_h": "rekey rate",
    "log_bytes": "traffic volume", "up_ratio": "upload ratio", "log_failed_auth": "failed auth attempts",
    "reneg_per_h": "renegotiation rate", "client_age_y": "client age",
}


def _add_traits(profiles: list[dict], feat: pd.DataFrame, labels: np.ndarray, top: int = 4) -> None:
    """Attach the features that most distinguish each group from the whole estate (z of group mean)."""
    cols = [c for c in TRAIT_LABELS if c in feat]
    mu, sd = feat[cols].mean(), feat[cols].std().replace(0, 1)
    for p in profiles:
        z = (feat[cols][labels == p["group"]].mean() - mu) / sd
        z = z.reindex(z.abs().sort_values(ascending=False).index)[:top]
        p["traits"] = [{"feature": TRAIT_LABELS[c], "z": round(float(v), 2),
                        "direction": "higher" if v > 0 else "lower"} for c, v in z.items() if abs(v) >= 0.5]
