"""Evaluation metrics: silhouette, purity vs known config classes, coverage."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import adjusted_rand_score, normalized_mutual_info_score, silhouette_samples


def purity(labels: np.ndarray, truth: np.ndarray) -> float:
    """Share of sessions whose group's majority class equals their own class."""
    ct = pd.crosstab(labels, truth)
    return float(ct.max(axis=1).sum() / ct.values.sum())


def inverse_purity(labels: np.ndarray, truth: np.ndarray) -> float:
    """How completely each known class is kept in one group (penalises fragmentation)."""
    return purity(truth, labels)


def evaluate_grouping(X: np.ndarray, labels: np.ndarray, truth: np.ndarray | None,
                      weak_mask: np.ndarray, profiles: list[dict], min_group_size: int,
                      sil_sample: int = 4000, seed: int = 7) -> dict:
    
    n = len(labels)
    idx = np.arange(n) if n <= sil_sample else np.random.default_rng(seed).choice(n, sil_sample, replace=False)
    n_groups = len(set(labels))
    if n_groups > 1:
        s_samp = silhouette_samples(X[idx], labels[idx])
        sil = float(np.mean(s_samp))
    else:
        s_samp, sil = np.zeros(len(idx)), 0.0

    sizes = pd.Series(labels).value_counts()
    big = set(sizes[sizes >= min_group_size].index)
    in_big = np.isin(labels[idx], list(big))
    coverage = float(np.mean(in_big & (s_samp >= 0)))

    systemic_groups = {p["group"] for p in profiles if p["systemic_findings"]}
    weak_cov = float(np.mean(np.isin(labels[weak_mask], list(systemic_groups)))) if weak_mask.any() else 1.0

    out = {
        "n_groups": int(n_groups),
        "n_groups_ge_min": int(len(big)),
        "singletons": int((sizes == 1).sum()),
        "silhouette": round(sil, 4),
        "coverage": round(coverage, 4),
        "weak_session_coverage": round(weak_cov, 4),
        "systemic_groups": int(sum(1 for p in profiles if p["is_systemic"])),
    }
    if truth is not None:
        out.update({
            "purity": round(purity(labels, truth), 4),
            "inverse_purity": round(inverse_purity(labels, truth), 4),
            "nmi": round(float(normalized_mutual_info_score(truth, labels)), 4),
            "ari": round(float(adjusted_rand_score(truth, labels)), 4),
        })
    return out
