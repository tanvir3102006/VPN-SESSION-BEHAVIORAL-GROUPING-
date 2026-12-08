# VPN Session Behaviour Grouping – Assessment Report

Sessions: **4000** · Gateways: **12** · Sessions with ≥1 critical/high finding: **2352** · Min group size: 40

## Metrics: proposed vs baseline

| Metric | Proposed (agglomerative k=8 + behavioural refinement) | Baseline (cipher-suite string) |
|---|---:|---:|
| Groups | 12 | 55 |
| Groups ≥ min size | 12 | 25 |
| Silhouette | 0.4751 | -0.0113 |
| Purity (vs config class) | 0.9818 | 0.8518 |
| Inverse purity | 0.8317 | 0.3275 |
| NMI | 0.9205 | 0.6495 |
| ARI | 0.8529 | 0.3553 |
| Coverage | 0.979 | 0.256 |
| Weak-session coverage | 0.875 | 0.6837 |
| Systemic groups | 8 | 14 |

## Session groups and weakness profiles

### G2 — IKEv1 · Aggressive · AES-128-CBC · DH2 · PSK+XAUTH · no-PFS · no-MFA
- Sessions: 406 (10.2%) · Mean risk: 88.9 (**Critical**) · Gateways: 6 · Distinct cipher strings: 13
- Distinguishing traits: higher aggressive mode (z=2.97), higher failed auth attempts (z=1.9), lower integrity strength (z=-1.38), lower AEAD usage (z=-1.38)
- Systemic weaknesses (≥60% of sessions):
  - **W02** Weak DH group (< 2048-bit / group 1,2,5) — 98% → Require DH group 19/20/21 (ECP) or at least group 14; drop modp768/1024/1536.
  - **W03** SHA-1 / MD5 integrity or PRF — 100% → Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20).
  - **W04** No Perfect Forward Secrecy — 98% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W05** IKEv1 Aggressive Mode (PSK hash exposure) — 100% → Disable aggressive mode; migrate remote access to IKEv2 with certificates/EAP.
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.
  - **W10** No MFA on user session — 99% → Enforce MFA for all user-facing VPN profiles.
  - **W11** Split tunnelling without MFA — 97% → Disable split tunnelling for unmanaged/no-MFA profiles or force-tunnel sensitive routes.
  - **W12** Outdated VPN client (> 1 year) — 93% → Push client upgrades; block clients older than the supported baseline via posture checks.
  - **W13** Repeated failed authentication (>= 3) — 66% → Investigate brute-force/credential stuffing; add lockout and rate limiting.

### G10 — TLS-VPN · AES-128-CBC · TLS1.0 · PASSWORD · no-MFA
- Sessions: 168 (4.2%) · Mean risk: 87.9 (**Critical**) · Gateways: 5 · Distinct cipher strings: 2
- Distinguishing traits: lower TLS version (z=-3.12), lower cert key strength (z=-2.48), lower DPD (z=-2.27), lower DH strength (z=-1.63)
- Systemic weaknesses (≥60% of sessions):
  - **W03** SHA-1 / MD5 integrity or PRF — 100% → Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20).
  - **W04** No Perfect Forward Secrecy — 98% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.
  - **W07** Legacy TLS (1.0/1.1) for SSL-VPN — 100% → Set minimum TLS 1.2 (prefer 1.3) on the SSL-VPN portal and clients.
  - **W08** Short RSA key (< 2048-bit) — 100% → Reissue gateway/client certificates with RSA-3072+ or ECDSA P-256/P-384.
  - **W10** No MFA on user session — 99% → Enforce MFA for all user-facing VPN profiles.
  - **W11** Split tunnelling without MFA — 96% → Disable split tunnelling for unmanaged/no-MFA profiles or force-tunnel sensitive routes.
  - **W12** Outdated VPN client (> 1 year) — 100% → Push client upgrades; block clients older than the supported baseline via posture checks.
  - **W14** Excessive renegotiation (> 1/h, non-WireGuard) — 95% → Disable client-initiated renegotiation; check for flapping tunnels / DoS.
  - **W15** Dead Peer Detection disabled — 97% → Enable DPD/keepalives so orphaned SAs are torn down.

### G9 — TLS-VPN · AES-128-CBC · TLS1.0 · PASSWORD · no-MFA
- Sessions: 180 (4.5%) · Mean risk: 84.3 (**Critical**) · Gateways: 5 · Distinct cipher strings: 2
- Distinguishing traits: lower TLS version (z=-3.11), lower DPD (z=-2.28), lower DH strength (z=-1.63), lower child SA lifetime (z=-1.58)
- Systemic weaknesses (≥60% of sessions):
  - **W03** SHA-1 / MD5 integrity or PRF — 100% → Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20).
  - **W04** No Perfect Forward Secrecy — 98% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.
  - **W07** Legacy TLS (1.0/1.1) for SSL-VPN — 100% → Set minimum TLS 1.2 (prefer 1.3) on the SSL-VPN portal and clients.
  - **W10** No MFA on user session — 99% → Enforce MFA for all user-facing VPN profiles.
  - **W11** Split tunnelling without MFA — 96% → Disable split tunnelling for unmanaged/no-MFA profiles or force-tunnel sensitive routes.
  - **W12** Outdated VPN client (> 1 year) — 100% → Push client upgrades; block clients older than the supported baseline via posture checks.
  - **W14** Excessive renegotiation (> 1/h, non-WireGuard) — 94% → Disable client-initiated renegotiation; check for flapping tunnels / DoS.
  - **W15** Dead Peer Detection disabled — 97% → Enable DPD/keepalives so orphaned SAs are torn down.

### G4 — IKEv1 · 3DES-CBC · DH2 · PSK · no-PFS
- Sessions: 384 (9.6%) · Mean risk: 82.5 (**Critical**) · Gateways: 5 · Distinct cipher strings: 7
- Distinguishing traits: lower cipher strength (z=-2.44), higher client age (z=1.93), higher traffic volume (z=1.89), higher session duration (z=1.79)
- Systemic weaknesses (≥60% of sessions):
  - **W01** Broken/legacy cipher (DES/3DES/RC4) — 100% → Move proposals to AES-256-GCM or ChaCha20-Poly1305; remove 3DES/DES from all proposal lists.
  - **W02** Weak DH group (< 2048-bit / group 1,2,5) — 98% → Require DH group 19/20/21 (ECP) or at least group 14; drop modp768/1024/1536.
  - **W03** SHA-1 / MD5 integrity or PRF — 100% → Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20).
  - **W04** No Perfect Forward Secrecy — 99% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.
  - **W09** Excessive SA lifetime (> 24h IKE or > 8h child SA) — 98% → Cap IKE SA at 24h and child SA at 8h (1h recommended) to bound key exposure.

### G7 — IKEv2 · AES-256-CBC · DH5 · PSK
- Sessions: 237 (5.9%) · Mean risk: 61.2 (**High**) · Gateways: 4 · Distinct cipher strings: 8
- Distinguishing traits: higher upload ratio (z=1.55), lower integrity strength (z=-1.38), lower AEAD usage (z=-1.38), higher session duration (z=1.18)
- Systemic weaknesses (≥60% of sessions):
  - **W02** Weak DH group (< 2048-bit / group 1,2,5) — 99% → Require DH group 19/20/21 (ECP) or at least group 14; drop modp768/1024/1536.
  - **W03** SHA-1 / MD5 integrity or PRF — 100% → Use SHA-256/384 integrity and PRF, or an AEAD cipher (GCM/ChaCha20).
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.

### G1 — IKEv2 · AES-256-GCM · DH19 · RSA-CERT · no-PFS · no-MFA
- Sessions: 413 (10.3%) · Mean risk: 49.5 (**High**) · Gateways: 9 · Distinct cipher strings: 14
- Distinguishing traits: lower DPD (z=-1.1), higher child SA lifetime (z=1.0), lower PFS (z=-0.91), higher IKE SA lifetime (z=0.86)
- Systemic weaknesses (≥60% of sessions):
  - **W04** No Perfect Forward Secrecy — 85% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W09** Excessive SA lifetime (> 24h IKE or > 8h child SA) — 95% → Cap IKE SA at 24h and child SA at 8h (1h recommended) to bound key exposure.
  - **W10** No MFA on user session — 64% → Enforce MFA for all user-facing VPN profiles.
  - **W12** Outdated VPN client (> 1 year) — 82% → Push client upgrades; block clients older than the supported baseline via posture checks.

### G11 — IKEv2 · AES-256-GCM · DH19 · PSK · no-PFS
- Sessions: 104 (2.6%) · Mean risk: 40.6 (**Medium**) · Gateways: 6 · Distinct cipher strings: 13
- Distinguishing traits: higher session duration (z=1.4), higher upload ratio (z=1.37), lower PFS (z=-1.23), lower auth strength (z=-1.13)
- Systemic weaknesses (≥60% of sessions):
  - **W04** No Perfect Forward Secrecy — 100% → Enable PFS on child SAs / use ECDHE-only TLS suites.
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.

### G8 — IKEv2 · AES-256-GCM · DH20 · PSK
- Sessions: 183 (4.6%) · Mean risk: 23.0 (**Medium**) · Gateways: 6 · Distinct cipher strings: 12
- Distinguishing traits: higher session duration (z=1.44), higher upload ratio (z=1.22), lower auth strength (z=-1.13), higher traffic volume (z=0.95)
- Systemic weaknesses (≥60% of sessions):
  - **W06** Pre-shared key / password-only authentication — 100% → Replace PSKs with certificate auth; for users, enforce SAML/EAP with MFA.

### G0 — IKEv2 · AES-256-GCM · DH19 · ECDSA-CERT
- Sessions: 854 (21.3%) · Mean risk: 10.7 (**Low**) · Gateways: 10 · Distinct cipher strings: 18
- Distinguishing traits: higher cert key strength (z=0.97), higher auth strength (z=0.84), higher PFS (z=0.8), higher AEAD usage (z=0.72)
- No systemic weaknesses.

### G6 — TLS-VPN · AES-256-GCM · TLS1.2 · SAML+CERT
- Sessions: 328 (8.2%) · Mean risk: 1.7 (**Low**) · Gateways: 6 · Distinct cipher strings: 4
- Distinguishing traits: lower child SA lifetime (z=-1.58), lower IKE SA lifetime (z=-1.58), higher MFA (z=1.04), lower client age (z=-0.85)
- No systemic weaknesses.

### G5 — TLS-VPN · AES-256-GCM · TLS1.2 · SAML+CERT
- Sessions: 337 (8.4%) · Mean risk: 1.5 (**Low**) · Gateways: 6 · Distinct cipher strings: 4
- Distinguishing traits: lower child SA lifetime (z=-1.58), lower IKE SA lifetime (z=-1.58), higher MFA (z=1.07), higher cert key strength (z=1.01)
- No systemic weaknesses.

### G3 — WireGuard · CHACHA20-POLY1305 · X25519-KEY
- Sessions: 406 (10.2%) · Mean risk: 1.2 (**Low**) · Gateways: 3 · Distinct cipher strings: 1
- Distinguishing traits: higher rekey rate (z=2.95), higher renegotiation rate (z=2.63), higher MFA (z=1.04), higher cert key strength (z=1.01)
- No systemic weaknesses.
