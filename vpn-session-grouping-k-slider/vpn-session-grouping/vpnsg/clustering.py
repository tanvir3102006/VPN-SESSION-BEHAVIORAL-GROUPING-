"""Proposed behavioural clustering and the mandatory cipher-suite-string baseline."""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.cluster import AgglomerativeClustering, KMeans
from sklearn.metrics import silhouette_score


@dataclass
class ClusterResult:
    labels: np.ndarray
    method: str
    k: int
    search: list = field(default_factory=list)   # [(method, k, silhouette)]
    by_k: dict = field(default_factory=dict)     # k -> (method, silhouette, labels) best per k


def baseline_cipher_grouping(df: pd.DataFrame) -> np.ndarray:
    """Baseline: one group per exact cipher-suite string (as logged by the gateway)."""
    codes, _ = pd.factorize(df["cipher_suite"].astype(str).str.strip())
    return codes.astype(int)


def _sample(X: np.ndarray, n: int, seed: int) -> np.ndarray:
    if len(X) <= n:
        return np.arange(len(X))
    return np.random.default_rng(seed).choice(len(X), n, replace=False)


def behavioural_clustering(X: np.ndarray, k_min: int = 3, k_max: int = 16, seed: int = 7,
                           methods: tuple = ("kmeans", "agglomerative"), sample: int = 3000) -> ClusterResult:
    """Model selection over k and algorithm by silhouette (computed on a sample for speed)."""
    idx = _sample(X, sample, seed)
    best, search, by_k = None, [], {}
    for k in range(k_min, k_max + 1):
        for m in methods:
            if m == "kmeans":
                lab = KMeans(n_clusters=k, n_init=10, random_state=seed).fit_predict(X)
            else:
                if len(X) > 8000:  # ward is O(n^2) memory; skip on big inputs
                    continue
                lab = AgglomerativeClustering(n_clusters=k, linkage="ward").fit_predict(X)
            s = float(silhouette_score(X[idx], lab[idx]))
            search.append({"method": m, "k": k, "silhouette": round(s, 4)})
            if k not in by_k or s > by_k[k][1]:
                by_k[k] = (m, s, lab)
            if best is None or s > best[0] + 1e-9:
                best = (s, m, k, lab)
    if best is None:
        raise ValueError("No clustering method could run (agglomerative is limited to 8,000 sessions).")
    _, m, k, lab = best
    return ClusterResult(labels=_relabel_by_size(lab), method=m, k=k, search=search,
                         by_k={kk: (mm, ss, _relabel_by_size(ll)) for kk, (mm, ss, ll) in by_k.items()})


def _relabel_by_size(lab: np.ndarray) -> np.ndarray:
    order = pd.Series(lab).value_counts().index
    mapping = {old: new for new, old in enumerate(order)}
    return np.array([mapping[x] for x in lab])


def refine_by_behaviour(Xb: np.ndarray, labels: np.ndarray, min_size: int, seed: int = 7,
                        min_silhouette: float = 0.25, max_sub: int = 4, sample: int = 2000) -> tuple[np.ndarray, list]:
    """Stage 2: inside each parameter family, split on behaviour when the split is well separated.

    A family is split into k (2..max_sub) sub-groups only if the within-family silhouette
    (full weighted feature space) is >= `min_silhouette` and every sub-group has >= `min_size` sessions. This
    is what separates e.g. healthy IKEv2 sessions from IKEv2 sessions on the *same cipher suite*
    that run without PFS, with 3-day SA lifetimes and no MFA.
    """
    out = labels.copy()
    next_label = labels.max() + 1
    log = []
    for g in sorted(set(labels)):
        idx = np.where(labels == g)[0]
        if len(idx) < 2 * min_size:
            continue
        Xg = Xb[idx]
        samp = _sample(Xg, sample, seed)
        best = None
        for k in range(2, max_sub + 1):
            lab = KMeans(n_clusters=k, n_init=10, random_state=seed).fit_predict(Xg)
            if np.bincount(lab).min() < min_size:
                continue
            s = float(silhouette_score(Xg[samp], lab[samp]))
            if best is None or s > best[0]:
                best = (s, k, lab)
        if best and best[0] >= min_silhouette:
            s, k, lab = best
            for sub in range(1, k):
                out[idx[lab == sub]] = next_label
                next_label += 1
            log.append({"parent": int(g), "k": k, "silhouette": round(s, 4)})
    return _relabel_by_size(out), log
