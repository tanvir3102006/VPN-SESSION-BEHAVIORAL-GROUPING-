"""Weakness rules, per-session risk scores and per-group weakness profiles."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str            # crypto | auth | session | hygiene
    severity: str            # critical | high | medium | low
    test: Callable[[pd.DataFrame], pd.Series]
    remediation: str


SEVERITY_POINTS = {"critical": 30, "high": 18, "medium": 9, "low": 4}


def _b(s: pd.Series) -> pd.Series:
    if s.dtype == bool:
        return s
    return s.astype(str).str.lower().isin(["true", "1", "yes", "y"])


RULES: list[Rule] = [
    Rule("W01", "Broken/legacy cipher (DES/3DES/RC4)", "crypto", "critical",
         lambda d: d["encryption"].isin(["DES-CBC", "3DES-CBC", "RC4"]),
         "Move proposals to AES-256-GCM or ChaCha20-Poly1305; remove 3DES/DES from all proposal lists."),
    Rule("W02", "Weak DH group (< 2048-bit / group 1,2,5)", "crypto", "critical",
         lambda d: d["dh_group"].astype(int).isin([1, 2, 5]) & ~d["protocol"].isin(["TLS-VPN"]),
         "Require DH group 19/20/21 (ECP) or at least group 14; drop modp768/1024/1536."),
    Rule("W03", "SHA-1 / MD5 integrity or PRF", "crypto", "high",
         lambda d: d["integrity"].isin(["SHA1", "MD5"]) | d.get("prf", pd.Series("", index=d.index)).isin(["SHA1", "MD5", "MD5-SHA1"]),
         "Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20)."),
    Rule("W04", "No Perfect Forward Secrecy", "crypto", "high",
         lambda d: ~_b(d["pfs"]),
         "Enable PFS on child SAs / use ECDHE-only TLS suites."),
    Rule("W05", "IKEv1 Aggressive Mode (PSK hash exposure)", "auth", "critical",
         lambda d: d["mode"].eq("aggressive"),
         "Disable aggressive mode; migrate remote access to IKEv2 with certificates/EAP."),
    Rule("W06", "Pre-shared key / password-only authentication", "auth", "high",
         lambda d: d["auth_method"].isin(["PSK", "PSK+XAUTH", "PASSWORD"]),
         "Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA."),
    Rule("W07", "Legacy TLS (1.0/1.1) for SSL-VPN", "crypto", "critical",
         lambda d: d["tls_version"].isin(["SSL3", "TLS1.0", "TLS1.1"]),
         "Set minimum TLS 1.2 (prefer 1.3) on the SSL-VPN portal and clients."),
    Rule("W08", "Short RSA key (< 2048-bit)", "crypto", "high",
         lambda d: (d["cert_key_bits"].astype(float) > 0) & (d["cert_key_bits"].astype(float) < 2048)
         & ~d["auth_method"].isin(["ECDSA-CERT", "X25519-KEY"]),
         "Reissue gateway/client certificates with RSA-3072+ or ECDSA P-256/P-384."),
    Rule("W09", "Excessive SA lifetime (> 24h IKE or > 8h child SA)", "session", "medium",
         lambda d: (d["ike_lifetime_s"].astype(float) > 86400) | (d["ipsec_lifetime_s"].astype(float) > 28800),
         "Cap IKE SA at 24h and child SA at 8h (1h recommended) to bound key exposure."),
    Rule("W10", "No MFA on user session", "auth", "high",
         lambda d: ~_b(d["mfa"]) & ~d["auth_method"].isin(["PSK"]),
         "Enforce MFA for all user-facing VPN profiles."),
    Rule("W11", "Split tunnelling without MFA", "session", "medium",
         lambda d: _b(d["split_tunnel"]) & ~_b(d["mfa"]),
         "Disable split tunnelling for unmanaged/no-MFA profiles or force-tunnel sensitive routes."),
    Rule("W12", "Outdated VPN client (> 1 year)", "hygiene", "medium",
         lambda d: (d["client_age_days"].astype(float) > 365) & ~d["auth_method"].eq("PSK"),
         "Push client upgrades; block clients older than the supported baseline via posture checks."),
    Rule("W13", "Repeated failed authentication (>= 3)", "auth", "medium",
         lambda d: d["failed_auth_attempts"].astype(float) >= 3,
         "Investigate brute-force/credential stuffing; add lockout and rate limiting."),
    Rule("W14", "Excessive renegotiation (> 1/h, non-WireGuard)", "session", "low",
         lambda d: (d["renegotiations"] / (d["duration_s"].clip(lower=30) / 3600) > 1) & ~d["protocol"].eq("WireGuard"),
         "Disable client-initiated renegotiation; check for flapping tunnels / DoS."),
    Rule("W15", "Dead Peer Detection disabled", "hygiene", "low",
         lambda d: ~_b(d["dpd"]),
         "Enable DPD/keepalives so orphaned SAs are torn down."),
]
RULE_INDEX = {r.id: r for r in RULES}


def evaluate(df: pd.DataFrame) -> pd.DataFrame:
    """Boolean matrix (sessions x rule ids) + risk_score column (0..100)."""
    m = pd.DataFrame({r.id: r.test(df).fillna(False).astype(bool).values for r in RULES}, index=df.index)
    pts = np.array([SEVERITY_POINTS[r.severity] for r in RULES])
    raw = m[[r.id for r in RULES]].values.astype(int) @ pts
    # Saturating scale: many findings approach 100 without hard clipping.
    m["risk_score"] = np.round(100 * (1 - np.exp(-raw / 70.0)), 1)
    return m


def tier(score: float) -> str:
    if score >= 70:
        return "Critical"
    if score >= 45:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"


def _mode(s: pd.Series):
    vc = s.astype(str).value_counts(dropna=False)
    return vc.index[0], float(vc.iloc[0] / len(s))


def group_profiles(df: pd.DataFrame, findings: pd.DataFrame, labels: np.ndarray,
                   systemic_threshold: float = 0.6, min_gateways: int = 2) -> list[dict]:
    """Build a weakness profile for every group label (label -1 = unassigned)."""
    out = []
    rule_ids = [r.id for r in RULES]
    for g in sorted(set(labels)):
        idx = np.where(labels == g)[0]
        sub, f = df.iloc[idx], findings.iloc[idx]
        prevalence = {rid: float(f[rid].mean()) for rid in rule_ids}
        systemic = [rid for rid in rule_ids if prevalence[rid] >= systemic_threshold]
        gateways = sorted(sub["gateway"].unique())
        mean_risk = float(f["risk_score"].mean())
        dom = {}
        for col in ["protocol", "mode", "encryption", "integrity", "dh_group", "auth_method", "tls_version"]:
            v, share = _mode(sub[col])
            dom[col] = {"value": str(v), "share": round(share, 3)}
        for col in ["pfs", "mfa", "split_tunnel", "dpd"]:
            dom[col] = {"value": round(float(_b(sub[col]).mean()), 3), "share": None}
        name_bits = [dom["protocol"]["value"]]
        if dom["mode"]["value"] == "aggressive":
            name_bits.append("Aggressive")
        name_bits.append(dom["encryption"]["value"])
        if dom["protocol"]["value"] == "TLS-VPN":
            name_bits.append(dom["tls_version"]["value"])
        elif dom["protocol"]["value"] != "WireGuard":
            name_bits.append(f"DH{dom['dh_group']['value']}")
        name_bits.append(dom["auth_method"]["value"])
        if dom["pfs"]["value"] < 0.5 and dom["protocol"]["value"] != "TLS-VPN":
            name_bits.append("no-PFS")
        if dom["mfa"]["value"] < 0.5 and dom["auth_method"]["value"] not in ("PSK",):
            name_bits.append("no-MFA")
        out.append({
            "group": int(g),
            "name": " · ".join(name_bits) if g != -1 else "Unassigned / outliers",
            "size": int(len(idx)),
            "share": round(len(idx) / len(df), 4),
            "mean_risk": round(mean_risk, 1),
            "tier": tier(mean_risk),
            "gateways": gateways,
            "n_gateways": len(gateways),
            "vendors": sorted(sub["vendor"].unique()) if "vendor" in sub else [],
            "n_users": int(sub["user"].nunique()) if "user" in sub else None,
            "distinct_cipher_strings": int(sub["cipher_suite"].nunique()),
            "top_cipher_strings": sub["cipher_suite"].value_counts().head(5).to_dict(),
            "prevalence": {k: round(v, 3) for k, v in prevalence.items()},
            "systemic_findings": systemic,
            "is_systemic": bool(systemic) and len(gateways) >= min_gateways,
            "dominant": dom,
            "behaviour": {
                "median_duration_h": round(float(sub["duration_s"].median() / 3600), 2),
                "median_ike_lifetime_h": round(float(sub["ike_lifetime_s"].median() / 3600), 2),
                "median_ipsec_lifetime_h": round(float(sub["ipsec_lifetime_s"].median() / 3600), 2),
                "median_client_age_d": int(sub["client_age_days"].median()),
                "mean_failed_auth": round(float(sub["failed_auth_attempts"].mean()), 2),
                "median_mb": round(float((sub["bytes_in"] + sub["bytes_out"]).median() / 1e6), 1),
                "split_tunnel_rate": round(float(_b(sub["split_tunnel"]).mean()), 3),
            },
            "remediation": [RULE_INDEX[r].remediation for r in systemic],
            "class_mix": sub["config_class"].value_counts().to_dict() if "config_class" in sub else {},
        })
    out.sort(key=lambda p: (p["group"] == -1, -p["mean_risk"]))
    return out
