"""Feature engineering: turn negotiated parameters + behaviour into a vector.

Vendor-neutral by construction: features come from the *parsed* parameters
(encryption, DH group, auth...) rather than the raw cipher-suite string, so the
same configuration on a Cisco and a strongSwan gateway lands in the same place.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

REQUIRED_COLUMNS = [
    "session_id", "gateway", "protocol", "mode", "encryption", "integrity", "dh_group", "auth_method",
    "cert_key_bits", "tls_version", "pfs", "mfa", "split_tunnel", "dpd", "ike_lifetime_s", "ipsec_lifetime_s",
    "duration_s", "bytes_in", "bytes_out", "rekey_count", "renegotiations", "failed_auth_attempts",
    "client_age_days", "cipher_suite",
]

# Security strength on a 0..1 scale (1 = strongest). Unknown values fall back to 0.5.
ENC_STRENGTH = {"DES-CBC": 0.0, "RC4": 0.0, "3DES-CBC": 0.2, "AES-128-CBC": 0.6, "AES-256-CBC": 0.75,
                "AES-128-GCM": 0.85, "AES-256-GCM": 1.0, "CHACHA20-POLY1305": 1.0}
INTEG_STRENGTH = {"NONE": 0.0, "MD5": 0.0, "SHA1": 0.3, "SHA256": 0.8, "SHA384": 1.0, "SHA512": 1.0, "AEAD": 1.0}
# Approximate symmetric-equivalent strength of each DH group.
DH_STRENGTH = {0: 0.0, 1: 0.0, 2: 0.1, 5: 0.3, 14: 0.6, 15: 0.7, 16: 0.8, 19: 0.85, 20: 1.0, 21: 1.0, 31: 1.0}
AUTH_STRENGTH = {"PASSWORD": 0.1, "PSK": 0.2, "PSK+XAUTH": 0.25, "EAP-MSCHAPV2": 0.3, "RSA-CERT": 0.8,
                 "ECDSA-CERT": 1.0, "SAML+CERT": 1.0, "X25519-KEY": 0.9}
TLS_STRENGTH = {"n/a": 1.0, "SSL3": 0.0, "TLS1.0": 0.1, "TLS1.1": 0.3, "TLS1.2": 0.8, "TLS1.3": 1.0}
PROTOCOLS = ["IKEv1", "IKEv2", "TLS-VPN", "WireGuard"]

NEGOTIATED_FEATURES = ["enc_strength", "integ_strength", "dh_strength", "auth_strength", "tls_strength",
                       "cert_strength", "aead", "pfs", "aggressive"] + [f"proto_{p}" for p in PROTOCOLS]
BEHAVIOUR_FEATURES = ["mfa", "split_tunnel", "dpd", "log_ike_life", "log_ipsec_life", "log_duration",
                      "rekeys_per_h", "log_bytes", "up_ratio", "log_failed_auth", "reneg_per_h", "client_age_y"]


CATEGORICAL = ["protocol", "mode", "encryption", "integrity", "auth_method", "tls_version", "cipher_suite"]


def load_sessions(path: str) -> pd.DataFrame:
    """Read a session CSV, keeping literal 'n/a' values and normalising categorical case/whitespace."""
    df = pd.read_csv(path, keep_default_na=False, na_values=[""], encoding="utf-8-sig")
    validate(df)
    for c in CATEGORICAL:
        df[c] = df[c].fillna("n/a").astype(str).str.strip()
    df["dh_group"] = pd.to_numeric(df["dh_group"], errors="coerce").fillna(0).astype(int)
    if "start_time" in df:
        df["start_time"] = pd.to_datetime(df["start_time"], errors="coerce")
    return df


def _bool(s: pd.Series) -> pd.Series:
    if s.dtype == bool:
        return s.astype(float)
    return s.astype(str).str.lower().isin(["true", "1", "yes", "y"]).astype(float)


def validate(df: pd.DataFrame) -> None:
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Input is missing required columns: {missing}")


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """Return an unscaled, human-readable feature frame (one row per session)."""
    validate(df)
    f = pd.DataFrame(index=df.index)
    f["enc_strength"] = df["encryption"].map(ENC_STRENGTH).fillna(0.5)
    f["integ_strength"] = df["integrity"].map(INTEG_STRENGTH).fillna(0.5)
    f["dh_strength"] = df["dh_group"].astype(int).map(DH_STRENGTH).fillna(0.5)
    f["auth_strength"] = df["auth_method"].map(AUTH_STRENGTH).fillna(0.5)
    f["tls_strength"] = df["tls_version"].map(TLS_STRENGTH).fillna(0.5)
    bits = df["cert_key_bits"].astype(float)
    is_ec = df["auth_method"].isin(["ECDSA-CERT", "X25519-KEY"])
    f["cert_strength"] = np.where(bits <= 0, 0.5, np.where(is_ec, 1.0, np.clip((bits - 1024) / 2048, 0, 1)))
    f["aead"] = (df["integrity"] == "AEAD").astype(float)
    f["pfs"] = _bool(df["pfs"])
    f["aggressive"] = (df["mode"] == "aggressive").astype(float)
    for p in PROTOCOLS:
        f[f"proto_{p}"] = (df["protocol"] == p).astype(float)

    dur_h = df["duration_s"].clip(lower=30) / 3600
    f["mfa"] = _bool(df["mfa"])
    f["split_tunnel"] = _bool(df["split_tunnel"])
    f["dpd"] = _bool(df["dpd"])
    f["log_ike_life"] = np.log1p(df["ike_lifetime_s"].astype(float))
    f["log_ipsec_life"] = np.log1p(df["ipsec_lifetime_s"].astype(float))
    f["log_duration"] = np.log1p(df["duration_s"].astype(float))
    f["rekeys_per_h"] = np.log1p(df["rekey_count"] / dur_h)
    total = (df["bytes_in"] + df["bytes_out"]).astype(float)
    f["log_bytes"] = np.log1p(total)
    f["up_ratio"] = df["bytes_out"] / total.replace(0, np.nan)
    f["up_ratio"] = f["up_ratio"].fillna(0)
    f["log_failed_auth"] = np.log1p(df["failed_auth_attempts"].astype(float))
    f["reneg_per_h"] = np.log1p(df["renegotiations"] / dur_h)
    f["client_age_y"] = (df["client_age_days"].astype(float) / 365).clip(upper=8)
    return f


def scale_features(feat: pd.DataFrame, behaviour_weight: float = 0.8) -> np.ndarray:
    """Standardise and weight the two feature blocks. Negotiated params weigh 1.0."""
    X = StandardScaler().fit_transform(feat[NEGOTIATED_FEATURES + BEHAVIOUR_FEATURES].values)
    w = np.r_[np.ones(len(NEGOTIATED_FEATURES)), np.full(len(BEHAVIOUR_FEATURES), behaviour_weight)]
    return X * w
