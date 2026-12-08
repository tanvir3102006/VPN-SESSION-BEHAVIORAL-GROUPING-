
from __future__ import annotations

import numpy as np
import pandas as pd

VENDORS = ["strongswan", "cisco", "fortinet", "paloalto"]

GATEWAYS = {
    # gateway id: vendor
    "gw-mum-01": "cisco", "gw-mum-02": "cisco", "gw-blr-01": "fortinet",
    "gw-blr-02": "fortinet", "gw-del-01": "paloalto", "gw-hyd-01": "strongswan",
    "gw-fra-01": "strongswan", "gw-lon-01": "paloalto", "gw-sgp-01": "cisco",
    "gw-nyc-01": "fortinet", "gw-dc-core": "strongswan", "gw-partner-01": "cisco",
}

CLASSES = {
    "IKEV2_MODERN": dict(
        weight=0.22, protocol="IKEv2", mode="n/a", encryption="AES-256-GCM", integrity="AEAD",
        prf="SHA384", dh_group=[20, 19], auth_method=["RSA-CERT", "ECDSA-CERT"], cert_key_bits=[3072, 4096],
        tls_version="n/a", pfs=True, ike_lifetime_s=("u", 14400, 86400), ipsec_lifetime_s=("u", 3600, 14400),
        duration_s=("ln", 8.3, 0.9), mfa=[True, True, True, False], split_tunnel=[False, False, True], dpd=True,
        client_age_days=("u", 5, 400),
        failed_auth=("p", 0.1), reneg_per_h=("u", 0, 0.2), bytes_scale=("ln", 18.0, 1.2), up_ratio=("u", 0.1, 0.35),
        gateways=["gw-mum-01", "gw-blr-01", "gw-del-01", "gw-hyd-01", "gw-fra-01", "gw-lon-01", "gw-sgp-01", "gw-nyc-01"],
    ),
    # Same cipher parameters as IKEV2_MODERN -> identical cipher string, but weak behaviour.
    "IKEV2_STALE_NOPFS": dict(
        weight=0.12, protocol="IKEv2", mode="n/a", encryption="AES-256-GCM", integrity="AEAD",
        prf="SHA384", dh_group=[20, 19, 14], auth_method=["RSA-CERT", "RSA-CERT", "ECDSA-CERT"], cert_key_bits=[2048, 3072],
        tls_version="n/a", pfs=[False, False, False, True], ike_lifetime_s=("u", 43200, 259200), ipsec_lifetime_s=("u", 21600, 172800),
        duration_s=("ln", 9.6, 0.9), mfa=[False, False, True], split_tunnel=[True, True, False], dpd=[False, True], client_age_days=("u", 250, 1100),
        failed_auth=("p", 0.4), reneg_per_h=("u", 0, 0.05), bytes_scale=("ln", 19.0, 1.3), up_ratio=("u", 0.1, 0.4),
        gateways=["gw-mum-02", "gw-blr-02", "gw-del-01", "gw-fra-01", "gw-nyc-01", "gw-sgp-01"],
    ),
    "LEGACY_S2S_3DES": dict(
        weight=0.10, protocol="IKEv1", mode="main", encryption="3DES-CBC", integrity="SHA1",
        prf="SHA1", dh_group=[2], auth_method=["PSK"], cert_key_bits=[0],
        tls_version="n/a", pfs=False, ike_lifetime_s=("u", 86400, 86400), ipsec_lifetime_s=("u", 28800, 86400),
        duration_s=("ln", 12.5, 0.5), mfa=False, split_tunnel=False, dpd=True, client_age_days=("u", 1500, 3000),
        failed_auth=("p", 0.05), reneg_per_h=("u", 0, 0.05), bytes_scale=("ln", 23.0, 1.0), up_ratio=("u", 0.4, 0.6),
        gateways=["gw-dc-core", "gw-mum-01", "gw-fra-01", "gw-sgp-01", "gw-nyc-01"],
    ),
    "IKEV1_AGGRESSIVE_PSK": dict(
        weight=0.11, protocol="IKEv1", mode="aggressive", encryption="AES-128-CBC", integrity="SHA1",
        prf="SHA1", dh_group=[5, 2], auth_method=["PSK+XAUTH"], cert_key_bits=[0],
        tls_version="n/a", pfs=False, ike_lifetime_s=("u", 28800, 86400), ipsec_lifetime_s=("u", 3600, 28800),
        duration_s=("ln", 8.0, 0.9), mfa=False, split_tunnel=True, dpd=True, client_age_days=("u", 300, 1500),
        failed_auth=("p", 3.5), reneg_per_h=("u", 0, 0.3), bytes_scale=("ln", 17.0, 1.2), up_ratio=("u", 0.1, 0.3),
        gateways=["gw-mum-02", "gw-blr-01", "gw-blr-02", "gw-hyd-01", "gw-del-01", "gw-nyc-01"],
    ),
    "PARTNER_DH2_SHA1": dict(
        weight=0.07, protocol="IKEv2", mode="n/a", encryption="AES-256-CBC", integrity="SHA1",
        prf="SHA1", dh_group=[2, 5], auth_method=["PSK"], cert_key_bits=[0],
        tls_version="n/a", pfs=True, ike_lifetime_s=("u", 28800, 86400), ipsec_lifetime_s=("u", 3600, 28800),
        duration_s=("ln", 11.5, 0.6), mfa=False, split_tunnel=False, dpd=True, client_age_days=("u", 700, 2000),
        failed_auth=("p", 0.05), reneg_per_h=("u", 0, 0.1), bytes_scale=("ln", 21.5, 1.0), up_ratio=("u", 0.3, 0.7),
        gateways=["gw-partner-01", "gw-dc-core", "gw-lon-01", "gw-fra-01"],
    ),
    # Branch site-to-site on modern ciphers but still PSK-authenticated.
    "IKEV2_BRANCH_PSK": dict(
        weight=0.08, protocol="IKEv2", mode="n/a", encryption="AES-256-GCM", integrity="AEAD",
        prf="SHA384", dh_group=[19, 14, 20], auth_method=["PSK"], cert_key_bits=[0],
        tls_version="n/a", pfs=[True, True, False], ike_lifetime_s=("u", 28800, 86400), ipsec_lifetime_s=("u", 3600, 28800),
        duration_s=("ln", 11.8, 0.7), mfa=False, split_tunnel=False, dpd=True, client_age_days=("u", 200, 1500),
        failed_auth=("p", 0.05), reneg_per_h=("u", 0, 0.1), bytes_scale=("ln", 21.0, 1.1), up_ratio=("u", 0.3, 0.6),
        gateways=["gw-dc-core", "gw-mum-01", "gw-blr-01", "gw-hyd-01", "gw-sgp-01", "gw-lon-01"],
    ),
    "SSLVPN_TLS_STRONG": dict(
        weight=0.18, protocol="TLS-VPN", mode="n/a", encryption="AES-256-GCM", integrity="AEAD",
        prf="SHA384", dh_group=[19, 20], auth_method=["SAML+CERT", "RSA-CERT"], cert_key_bits=[2048, 3072],
        tls_version=["TLS1.2", "TLS1.3"], pfs=True, ike_lifetime_s=("u", 0, 0), ipsec_lifetime_s=("u", 0, 0),
        duration_s=("ln", 8.5, 0.9), mfa=True, split_tunnel=False, dpd=True, client_age_days=("u", 5, 150),
        failed_auth=("p", 0.15), reneg_per_h=("u", 0, 0.2), bytes_scale=("ln", 18.0, 1.3), up_ratio=("u", 0.1, 0.3),
        gateways=["gw-blr-01", "gw-blr-02", "gw-del-01", "gw-lon-01", "gw-nyc-01", "gw-mum-01"],
    ),
    "SSLVPN_LEGACY_TLS10": dict(
        weight=0.09, protocol="TLS-VPN", mode="n/a", encryption="AES-128-CBC", integrity="SHA1",
        prf="MD5-SHA1", dh_group=[0], auth_method=["PASSWORD"], cert_key_bits=[1024, 2048],
        tls_version=["TLS1.0", "TLS1.1"], pfs=False, ike_lifetime_s=("u", 0, 0), ipsec_lifetime_s=("u", 0, 0),
        duration_s=("ln", 8.8, 1.0), mfa=False, split_tunnel=True, dpd=False, client_age_days=("u", 900, 2500),
        failed_auth=("p", 2.0), reneg_per_h=("u", 2, 8), bytes_scale=("ln", 17.0, 1.4), up_ratio=("u", 0.1, 0.3),
        gateways=["gw-blr-02", "gw-del-01", "gw-hyd-01", "gw-mum-02", "gw-sgp-01"],
    ),
    "WIREGUARD": dict(
        weight=0.11, protocol="WireGuard", mode="n/a", encryption="CHACHA20-POLY1305", integrity="AEAD",
        prf="BLAKE2s", dh_group=[31], auth_method=["X25519-KEY"], cert_key_bits=[256],
        tls_version="n/a", pfs=True, ike_lifetime_s=("u", 120, 120), ipsec_lifetime_s=("u", 120, 120),
        duration_s=("ln", 9.0, 0.8), mfa=True, split_tunnel=False, dpd=True, client_age_days=("u", 5, 200),
        failed_auth=("p", 0.05), reneg_per_h=("u", 25, 35), bytes_scale=("ln", 18.5, 1.2), up_ratio=("u", 0.1, 0.4),
        gateways=["gw-hyd-01", "gw-fra-01", "gw-dc-core"],
    ),
}

# --------------------------------------------------------------------------
# Vendor-specific cipher-suite string rendering (what the baseline groups on).
# --------------------------------------------------------------------------
_ENC_TOKENS = {
    "strongswan": {"AES-256-GCM": "aes256gcm16", "AES-256-CBC": "aes256", "AES-128-CBC": "aes128", "3DES-CBC": "3des"},
    "cisco": {"AES-256-GCM": "aes-gcm-256", "AES-256-CBC": "aes-256", "AES-128-CBC": "aes", "3DES-CBC": "3des"},
    "fortinet": {"AES-256-GCM": "AES256GCM", "AES-256-CBC": "AES256", "AES-128-CBC": "AES128", "3DES-CBC": "3DES"},
    "paloalto": {"AES-256-GCM": "aes-256-gcm", "AES-256-CBC": "aes-256-cbc", "AES-128-CBC": "aes-128-cbc", "3DES-CBC": "3des"},
}
_HASH_TOKENS = {
    "strongswan": {"SHA1": "sha1", "SHA384": "prfsha384", "AEAD": ""},
    "cisco": {"SHA1": "sha", "SHA384": "sha384", "AEAD": ""},
    "fortinet": {"SHA1": "SHA1", "SHA384": "SHA384", "AEAD": ""},
    "paloalto": {"SHA1": "sha1", "SHA384": "sha384", "AEAD": ""},
}
_DH_TOKENS = {
    "strongswan": {2: "modp1024", 5: "modp1536", 14: "modp2048", 19: "ecp256", 20: "ecp384"},
    "cisco": {2: "group 2", 5: "group 5", 14: "group 14", 19: "group 19", 20: "group 20"},
    "fortinet": {2: "DH2", 5: "DH5", 14: "DH14", 19: "DH19", 20: "DH20"},
    "paloalto": {2: "group2", 5: "group5", 14: "group14", 19: "group19", 20: "group20"},
}
_TLS_IANA = {
    ("AES-256-GCM", 19): "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    ("AES-256-GCM", 20): "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    ("AES-128-CBC", 0): "TLS_RSA_WITH_AES_128_CBC_SHA",
}
_TLS_OPENSSL = {
    ("AES-256-GCM", 19): "ECDHE-ECDSA-AES256-GCM-SHA384",
    ("AES-256-GCM", 20): "ECDHE-RSA-AES256-GCM-SHA384",
    ("AES-128-CBC", 0): "AES128-SHA",
}


def render_cipher_string(row: dict, vendor: str) -> str:
    proto = row["protocol"]
    if proto == "WireGuard":
        return "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    if proto == "TLS-VPN":
        key = (row["encryption"], row["dh_group"])
        table = _TLS_IANA if vendor in ("paloalto", "cisco") else _TLS_OPENSSL
        return table.get(key, f"{row['encryption']}-{row['integrity']}")
    enc = _ENC_TOKENS[vendor][row["encryption"]]
    h = _HASH_TOKENS[vendor][row["integrity"] if row["integrity"] != "AEAD" else "AEAD"]
    if row["integrity"] == "AEAD":
        h = _HASH_TOKENS[vendor]["SHA384"]
    dh = _DH_TOKENS[vendor][row["dh_group"]]
    ver = "ikev1" if proto == "IKEv1" else "ikev2"
    if vendor == "strongswan":
        return f"{ver}:{enc}-{h}-{dh}"
    if vendor == "cisco":
        return f"{ver.upper()} esp-{enc} esp-{h}-hmac {dh}"
    if vendor == "fortinet":
        return f"{enc}-{h} {dh}"
    return f"{ver}/{enc}/{h}/{dh}"


def _draw(spec, rng):
    if isinstance(spec, list):
        return spec[rng.integers(len(spec))]
    if isinstance(spec, tuple):
        kind = spec[0]
        if kind == "u":
            return float(rng.uniform(spec[1], spec[2])) if spec[1] != spec[2] else float(spec[1])
        if kind == "ln":
            return float(rng.lognormal(spec[1], spec[2]))
        if kind == "p":
            return int(rng.poisson(spec[1]))
    return spec


def generate_sessions(n: int = 4000, seed: int = 7, noise: float = 0.15) -> pd.DataFrame:
    """Generate `n` sessions. `noise` is the share of sessions with one parameter perturbed."""
    rng = np.random.default_rng(seed)
    names = list(CLASSES)
    weights = np.array([CLASSES[c]["weight"] for c in names])
    weights = weights / weights.sum()
    labels = rng.choice(names, size=n, p=weights)
    start = pd.Timestamp("2026-11-01")
    users = [f"u{idx:04d}" for idx in range(900)]

    rows = []
    for i, cls in enumerate(labels):
        spec = CLASSES[cls]
        gw = spec["gateways"][rng.integers(len(spec["gateways"]))]
        vendor = GATEWAYS[gw]
        r = {
            "session_id": f"S{i:06d}",
            "start_time": start + pd.Timedelta(seconds=int(rng.uniform(0, 30 * 86400))),
            "gateway": gw,
            "vendor": vendor,
            "user": users[rng.integers(len(users))] if spec["auth_method"] != ["PSK"] else f"peer-{gw}-{rng.integers(20):02d}",
            "config_class": cls,
        }
        for key in ["protocol", "mode", "encryption", "integrity", "prf", "dh_group", "auth_method",
                    "cert_key_bits", "tls_version", "pfs", "mfa", "split_tunnel", "dpd"]:
            r[key] = _draw(spec[key], rng)
        for key in ["ike_lifetime_s", "ipsec_lifetime_s", "duration_s", "client_age_days", "failed_auth",
                    "reneg_per_h", "bytes_scale", "up_ratio"]:
            r[key] = _draw(spec[key], rng)

        # Drift / misconfiguration noise: one parameter perturbed per noisy session.
        if rng.random() < noise:
            pick = rng.integers(8)
            if pick == 0:
                r["mfa"] = not r["mfa"]
            elif pick == 1:
                r["split_tunnel"] = not r["split_tunnel"]
            elif pick == 2:
                r["client_age_days"] = float(rng.uniform(5, 2500))
            elif pick == 3:
                r["dpd"] = not r["dpd"]
            elif pick == 4 and r["protocol"] in ("IKEv1", "IKEv2"):
                r["dh_group"] = int(rng.choice([2, 5, 14, 19, 20]))
            elif pick == 5:
                r["failed_auth"] = int(rng.poisson(4))
            elif pick == 6 and r["protocol"] in ("IKEv1", "IKEv2"):
                r["ipsec_lifetime_s"] = float(rng.choice([3600, 28800, 86400]))
            elif pick == 7 and r["protocol"] != "WireGuard":
                r["pfs"] = not r["pfs"]

        dur = max(r["duration_s"], 30.0)
        total = r.pop("bytes_scale")
        up = r.pop("up_ratio")
        r["duration_s"] = round(dur, 1)
        r["bytes_out"] = int(total * up)
        r["bytes_in"] = int(total * (1 - up))
        r["failed_auth_attempts"] = r.pop("failed_auth")
        life = r["ipsec_lifetime_s"]
        r["rekey_count"] = int(dur // life) if life > 0 else 0
        r["renegotiations"] = int(rng.poisson(r.pop("reneg_per_h") * dur / 3600))
        r["client_age_days"] = int(r["client_age_days"])
        r["cipher_suite"] = render_cipher_string(r, vendor)
        rows.append(r)

    df = pd.DataFrame(rows)
    return df.sort_values("start_time").reset_index(drop=True)


if __name__ == "__main__":  # pragma: no cover
    d = generate_sessions(500)
    print(d.head())
    print(d.cipher_suite.value_counts())
