# pqc-pki-obs

[![CI](https://github.com/pushkarreddyy/pqc-pki-obs/actions/workflows/ci.yml/badge.svg)](https://github.com/pushkarreddyy/pqc-pki-obs/actions/workflows/ci.yml)
[![Observatory](https://github.com/pushkarreddyy/pqc-pki-obs/actions/workflows/pages.yml/badge.svg)](https://pushkarreddyy.github.io/pqc-pki-obs/)
[![Go 1.27.5](https://img.shields.io/badge/Go-1.27.5%20%28CGO__ENABLED%3D0%29-00ADD8?logo=go&logoColor=white)](go.mod)
[![CycloneDX 1.7](https://img.shields.io/badge/CBOM-CycloneDX%201.7-0F4C81)](cbom.go)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[**Live Observatory Dashboard**](https://pushkarreddyy.github.io/pqc-pki-obs/) · [2026-12-30 Findings](#verified-public-cohort-snapshot-2026-12-30t121227z) · [Architecture](#architecture--zero-dependency-stack) · [Decision Graphs](#decision-trees--cyclonedx-17-dependency-graph) · [Probe Matrix](#causal-tls-probe-matrix) · [Quickstart](#reproducible-cli-quickstart)

**Post-Quantum TLS & 2027 WebPKI Transition Observatory** — a single-binary, standard-library-only Go (`1.27.5`, `CGO_ENABLED=0`) measurement tool for auditing post-quantum hybrid key exchange, legacy TLS 1.2 downgrade exposure, CDN edge termination masking, 2027 ECDSA P-256 CA distrust paths, CA/Browser Forum `SC-081v3` certificate lifetimes, and CycloneDX 1.7 Cryptographic Bills of Materials (CBOM).

---

## Verified Public Cohort Snapshot (`2026-12-30T12:12:27Z`)

**Live Dashboard:** [`https://pushkarreddyy.github.io/pqc-pki-obs/`](https://pushkarreddyy.github.io/pqc-pki-obs/) · **Dataset:** [`web/data/latest.json`](web/data/latest.json) · **CycloneDX 1.7 CBOM:** [`web/data/cbom.json`](web/data/cbom.json) · **Target List:** [`targets.csv`](targets.csv)

Scanned **88 live DNS-verified endpoints** curated strictly from official public registries ([RBI Banklinks `.bank.in` directory](https://rbi.org.in/Scripts/Banklinks.aspx), [MeitY CCA Licensed CAs](https://cca.gov.in/licensed_ca.html), Indian DPI/`.gov.in` portals, and Canadian OSFI Big Six / federal portals) from a single vantage using `--workers 8 --timeout 8s --spacing 500ms --retry-wait 30s --aia-fetch --redact-edge-pop` (synced CCADB bundle `a6df22f0...` and CDN CIDRs `ed3bcc3b...` at `2026-12-30T12:09:55Z`).

### Key Empirical Findings

- **CDN Edge Masking (`55.2%` Overall vs. `24.0%` Non-CDN Origin PQC):** Out of `87` reachable endpoints (`1` unreachable: `bankofmaharashtra.bank.in` `:443` timeout across 2× retry), **`48/87` (`55.2%`)** negotiated `X25519MLKEM768`. However, **`36/37` (`97.3%`)** `EDGE_CDN_TERMINATED` endpoints terminate PQC at a CDN (`Akamai`, `Cloudflare`, `CloudFront`, `Fastly`, `Imperva`, `Azure Front Door`), whereas only **`12/50` (`24.0%`)** reachable non-CDN origin/LB endpoints support `X25519MLKEM768`. Among India's `.bank.in` Public Sector Banks, **`0/9` reachable non-CDN origin PSBs (`0.0%`)** negotiate PQC.
- **2027 P-256 CA Distrust Split (`5` Browsers-Blocked, `2` Post-Cutoff Expiries):** `5` endpoints chained strictly through ECDSA P-256 intermediates (`BLOCKED_P256_CA` across Chrome, Edge, Firefox, Apple for `2027-03-15`), while `0` failed Windows root-only (`2027-02-23`):
  - **Expiring *after* March 15, 2027 (require explicit rotation off Sectigo `E36`):** `www.bankofcanada.ca` (`notAfter: 2027-06-03`, Windows `CLEAN_NON_P256_CA`) and `www.idfcfirst.bank.in` (`notAfter: 2027-04-11`, Windows `CLEAN_NON_P256_CA`).
  - **Short-lived `WE1` certificates (`notAfter` Feb 19–21, 2027; `CROSS_SIGN_SURVIVES_MIXED_PATHS` on Windows):** `www.kotak.bank.in`, `www.pantasign.com`, and `pq.cloudflareresearch.com`.
- **India CCA §3.4 TLS 1.3 Audit (`2026-12-30`):** Across `19` verified public CCA-licensed CA portals, `2/19` (`www.e-mudhra.com`, `www.safescrypt.com`) negotiated `CLASSICAL_TLS12_ONLY` (`NON_COMPLIANT_NO_TLS13`), and `2/19` (`www.ncodesolutions.com`, `www.safescrypt.com`) omitted intermediates on the wire (`server_chain_incomplete: true`, rescued offline). Notably, `cca.gov.in`, `www.gst.gov.in`, and Canada's `www.cyber.gc.ca` also negotiated `CLASSICAL_TLS12_ONLY`.
- **`SC-081v3` `+1s` Precision & Classical-Rejected Anomaly:** `www.gst.gov.in` and `www.safescrypt.com` both triggered `EXCEEDS_SHOULD_BUFFER` on GlobalSign `199.00001157d` (`199d + 1s` inclusive) certificates. Both `uidai.gov.in` and `myaadhaar.uidai.gov.in` rejected classical-only Probe A (`handshake failure`) while negotiating `X25519MLKEM768` (`0x11ec`) on Probe B (`CLASSICAL_PROBE_A_REJECTED`).

### Cohort Breakdown (`Overall` / `Non-CDN Origin`)

| Cohort | Scanned (Reach) | `X25519MLKEM768` Overall | `X25519MLKEM768` Non-CDN Origin | `CLASSICAL_TLS12_ONLY` | Browser `BLOCKED_P256_CA` | Other Notable Signals |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `india_cca_licensed_cas` | `19` (`19`) | `7/19` | `4/16` | `2` (`NON_COMPLIANT_NO_TLS13`) | `1` (`www.pantasign.com`) | `2` incomplete wire chains |
| `india_rbi_psb` (`.bank.in`) | `12` (`11`) | `2/11` | `0/9` (`0.0%`) | `0` | `0` | `1` `:443` timeout (`bankofmaharashtra.bank.in`) |
| `india_rbi_private_sfb_pay` | `28` (`28`) | `19/28` | `5/14` | `2` (`cityunionbank`, `bandhan`) | `2` (`idfcfirst`, `kotak`) | `1` post-Mar-15 expiry (`2027-04-11`) |
| `india_dpi_and_regulators` | `14` (`14`) | `8/14` | `2/8` | `2` (`cca.gov.in`, `www.gst.gov.in`) | `0` | `2` `CLASSICAL_PROBE_A_REJECTED` (`uidai`) |
| `canada_osfi_and_gov` | `10` (`10`) | `8/10` | `0/1` (`www.cyber.gc.ca` TLS 1.2) | `1` (`www.cyber.gc.ca`) | `1` (`www.bankofcanada.ca`) | `1` post-Mar-15 expiry (`2027-06-03`); `www.canada.ca` CDN TLS 1.3 Classical |
| `global_benchmark` | `5` (`5`) | `4/5` | `1/2` | `0` | `1` (`pq.cloudflareresearch.com`) | `github.com` non-CDN classical TLS 1.3 |
| **Total** | **`88` (`87`)** | **`48/87` (`55.2%`)** | **`12/50` (`24.0%`)** | **`7/87`** | **`5/87`** | `6` confirmed on 2× retry; `0` `SC-081v3` MUST violations |

---

## Problem Statement

Conventional TLS and certificate scanners systematically misclassify real-world post-quantum and WebPKI transition risk across four failure modes:

1. **CDN Edge Masking**: Scanning an edge-terminated hostname measures the CDN point of presence rather than the origin infrastructure's TLS stack, hiding origin readiness behind `EDGE_CDN_TERMINATED` responses.
2. **ISP / DPI / Middlebox Split-ClientHello Drops**: Post-quantum hybrid `ClientHello` messages (such as `X25519MLKEM768`, `0x11ec`) frequently exceed a 1,460-byte TCP MSS (`multi_segment_client_hello: true`), causing stateful middleboxes or DPI devices to reset, time out, or reject the handshake even when classical TLS succeeds.
3. **Server-Preference "Hybrid Theater"**: Servers that negotiate a classical key exchange group when offered both hybrid and classical groups, even while accepting strict PQ key exchange if forced, give false confidence unless classical-preference and strict-PQ probes are contrasted.
4. **Cross-Signed 2027 ECDSA P-256 CA Paths & Incomplete Chains**: A server serving an ECDSA P-256 CA chain on the wire may remain trusted if an untainted RSA/P-384 cross-sign path exists in CCADB (`CROSS_SIGN_SURVIVES_MIXED_PATHS`), or fail wire-only validation because an intermediate was omitted (`server_chain_incomplete: true`).

---

## Core Capabilities & Auditability Guarantee

1. **Causal 4-Probe Wire-Level TLS Matrix ([`probe.go`](probe.go))**: Pins one SSRF-validated IP and executes Probes `A`–`D` through a record/handshake sniffer (`connSniffer`) to separate preference, middlebox MTU drops, and TLS 1.2 downgrade exposure.
2. **Offline CCADB Multi-Store & Cross-Sign Verifier ([`pki.go`](pki.go))**: Verifies chains against isolated offline Chrome, Apple, Microsoft, and Mozilla root pools (never `x509.SystemCertPool()`), evaluating wire vs. full-pool trust, 2027 P-256 CA distrust dates, `SC-081v3` inclusive-second caps, and scoped India CCA §3.4 / CERT-In `CIAD-2026-0063` posture.
3. **5-Signal CDN Edge vs. Origin Attribution ([`cdn.go`](cdn.go))**: Correlates synchronized CDN CIDRs, Team Cymru origin ASNs, CNAME boundaries, direct pinned-IP HTTP `HEAD` headers, and certificate metadata to split reporting between `overall` and `non_cdn_origin`.
4. **CycloneDX 1.7 (ECMA-424 2nd Edition) CBOM Export ([`cbom.go`](cbom.go))**: Generates deterministic, deduplicated JSON CBOM documents (`bom-1.7.schema.json`) with `RawTBSCertificate` fingerprints, cipher suite IDs, `tlsGroups`, and hybrid `combiner` dependency graphs.

### Zero-Magic-Score Auditability Guarantee

`pqc-pki-obs` emits **categorical enums, booleans, and raw protocol/certificate telemetry only**—never opaque `0–100` readiness scores or `A–F` grades. Every classification in CLI output, `web/data/latest.json`, and [`web/index.html`](web/index.html) maps directly to observable wire behavior or ASN.1/CCADB fields.

---

## Architecture & Zero-Dependency Stack

- **Toolchain**: `Go 1.27.5` ([`go.mod`](go.mod)), pure Go standard library with zero third-party module dependencies, compiled with `CGO_ENABLED=0` into a standalone binary.
- **Dashboard**: Single static HTML/CSS/JS page ([`web/index.html`](web/index.html)) with no Node.js, npm, build pipeline, Docker, WSL2, SQLite, or DuckDB dependencies.
- **Reproducible Snapshot vs. Empty-State Fallback**: `data/` and `runs/` are excluded by [`.gitignore`](.gitignore), while [`web/data/latest.json`](web/data/latest.json) and [`web/data/cbom.json`](web/data/cbom.json) ship the verified `2026-12-30T12:12:27Z` public registry snapshot from [`targets.csv`](targets.csv) (zero synthetic records). If `./data/latest.json` is absent or removed locally, [`web/index.html`](web/index.html) displays an explicit empty-state banner with reproduction commands rather than placeholder data.

| File | Responsibility |
| :--- | :--- |
| [`main.go`](main.go) | CLI router (`sync-ccadb`, `check`, `scan`), CCADB V5 & CDN CIDR sync (`syncAll`), atomic JSON writers, input/path guards |
| [`probe.go`](probe.go) | SSRF IP guard (`ValidatePublicAddr`), TLS record/handshake `connSniffer`, Probes `A`–`D` (`RunProbe`, `ClassifyPQC`) |
| [`pki.go`](pki.go) | Offline CCADB `StorePools`, leaf/PQC key inspection (`crypto/mldsa`), bounded SSRF-safe AIA fetch (`AnalyzePKI`), `EvalSC081v3`, `EvalCCASec34AndCertIn` |
| [`cdn.go`](cdn.go) | Longest-prefix CIDR matcher (`NewCDNMatcher`), Team Cymru TXT, CNAME, pinned-IP HTTP `HEAD`, and cert metadata classifier (`AnalyzeCDN`) |
| [`cbom.go`](cbom.go) | Deterministic CycloneDX 1.7 CBOM builder (`GenerateCBOM`, `NewUUIDv4URN`) |
| [`scan.go`](scan.go) | Concurrent cohort scanner, `exclude.txt` filtering, `30s` confirmation retry pass, split summary aggregator, JSONL/JSON/CBOM output |
| [`web/index.html`](web/index.html) | Static dashboard with UTC cutoff countdowns, provenance view, `Overall` vs. `Non-CDN Origin-Terminated Only` toggle, filters, and sortable audit table |

### End-to-End Intertwined Pipeline & Feedback Loops

Both [`scan`](scan.go) and [`check`](main.go) orchestrate the same SSRF-guarded probe, offline multi-store PKI, 5-signal CDN attribution, and CycloneDX 1.7 CBOM components, with cross-stage couplings for provenance, AIA chain rescue, confirmation retries, and CDN edge vs. origin splitting:

```mermaid
flowchart TB
    classDef sync fill:#0f4c81,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef sched fill:#1e293b,stroke:#94a3b8,stroke-width:2px,color:#f8fafc
    classDef probe fill:#065f46,stroke:#34d399,stroke-width:2px,color:#ecfdf5
    classDef pki fill:#4c1d95,stroke:#a78bfa,stroke-width:2px,color:#f5f3ff
    classDef cdn fill:#9a3412,stroke:#fb923c,stroke-width:2px,color:#fff7ed
    classDef retry fill:#881337,stroke:#fb7185,stroke-width:2px,color:#fff1f2
    classDef sink fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f0f9ff
    classDef artifact fill:#172554,stroke:#93c5fd,stroke-width:2px,stroke-dasharray:4 2,color:#eff6ff

    subgraph SG_TOP["1 and 2. Authority Sync, Target Intake and Scheduler — main.go and scan.go"]
        SYNC["`**sync-ccadb SHA-256 and Validity Gate**
        CCADB V5, 1990-2020 PEMs, Mozilla Intermediates
        Cloudflare, CloudFront, Fastly CIDRs
        Verify digests, drop Revoked and Expired`"]:::sync
        B_CCADB[("`data/ccadb-bundle.json
        Chrome, Apple, MS, Mozilla Roots`")]:::artifact
        B_CDN[("`data/cdn-cidrs.json
        Normalized CDN CIDRs`")]:::artifact

        INTAKE["`**targets.csv + exclude.txt**
        BOM strip, validateCheckDomain
        Exact host vs .suffix rules
        Count targets_excluded`"]:::sched
        POOL["`**Scheduler and Single-Host Entry**
        scan: 1..32 workers, max 1/host, TCP 443
        check: direct host (skips retry, outputs JSON)`"]:::sched

        SYNC -->|"writeJSONAtomic"| B_CCADB
        SYNC -->|"writeJSONAtomic"| B_CDN
        INTAKE -->|"Filtered active targets"| POOL
    end

    subgraph SG_PROBE["3. SSRF-Guarded Causal TLS Engine — probe.go"]
        SSRF["`**SSRF Guard and IP Pinning**
        ValidatePublicAddr, Dialer.Control check
        Skip IPv4 DNS64 64:ff9b::/96
        Pin 1st responding IP across up to 3`"]:::probe
        PROBES["`**Spaced Probes A..D + connSniffer**
        min 500ms floor or --spacing 0s
        ClientHello above 1460B, HRR, Alerts, Non-TLS
        A: Classical, B: Hybrid 0x11ec, C: PQ, D: 1.2`"]:::probe
        PROBE_OUT(["`**ProbeResult**
        pqc_kex_status, downgrade_surface
        pinned_ip, PeerCerts, LegacyTLS12`"]):::probe

        SSRF --> PROBES --> PROBE_OUT
    end

    subgraph SG_POST["4. Intertwined Post-Handshake Analysis — pki.go and cdn.go"]
        PKI_POOL["`**Wire vs CCADB Pools + Optional AIA Rescue**
        Isolated Chrome, Apple, MS, Mozilla CertPools
        Flag incomplete wire chain; if --aia-fetch and failed:
        fetch CA certs (depth max 2, 4 reqs, 64 KiB, 3 redirs, 3s)`"]:::pki
        PKI_RULES["`**2027 P-256, SC-081v3 and India Rules**
        Win 02-23 root-only, Browsers 03-15 any-CA
        Apple 01-15 direct-issuer signing check
        SC-081v3 +1s math, CCA Sec 3.4, CERT-In notes`"]:::pki

        CDN_ATTR["`**5-Signal CDN Attribution**
        1. CIDR LPM, 2. Cymru ASN
        3. CNAME label, 4. Pinned HEAD
        5. Tier-2 Cert Meta`"]:::cdn
        CDN_OUT(["`**TerminationLayer**
        EDGE_CDN_TERMINATED
        CLOUD_IAAS_OR_LB
        ORIGIN_OR_SELF_HOSTED`"]):::cdn

        PKI_POOL --> PKI_RULES
        CDN_ATTR --> CDN_OUT
    end

    subgraph SG_RETRY["5. Confirmation Retry and Pass-1 Preservation — scan.go"]
        RETRY_GATE{"Unreachable, MTU drop, or p256_any_blocked?"}:::retry
        RETRY_PASS["`**Pass 2 after --retry-wait 30s**
        Re-run Probe, PKI, CDN; if Pass 1 Blocked
        and Pass 2 Unreachable: preserve Pass 1 PKI,
        retry_confirmed false, RETRY_PASS2_UNREACHABLE`"]:::retry

        RETRY_GATE -->|"Yes"| RETRY_PASS
    end

    subgraph SG_SINK["6. Split Telemetry, CycloneDX 1.7 CBOM and Static UI — cbom.go and web"]
        CONVERGE["`**buildScanSummary and Sorted Targets**
        Split EDGE_CDN_TERMINATED vs Non-CDN Origin
        Produce overall, non_cdn_origin, by_cohort`"]:::sink
        CBOM["`**GenerateCBOM CycloneDX 1.7**
        Dedup Raw vs TBS hashes, SPKI keys
        Combiner to ML-KEM and ECDH`"]:::sink
        O_JSONL[("`runs/latest.jsonl`")]:::artifact
        O_JSON[("`web/data/latest.json
        Split metrics + provenance`")]:::artifact
        O_CBOM[("`web/data/cbom.json
        bom-1.7.schema.json`")]:::artifact
        UI["`**Static UI — web/index.html**
        UTC cutoffs, Overall vs Non-CDN
        Filters, empty-state guard`"]:::sink

        CONVERGE --> O_JSONL
        CONVERGE --> O_JSON
        CONVERGE --> CBOM --> O_CBOM
        O_JSON -->|"fetch latest.json"| UI
        O_CBOM -.->|"Inspect/download link"| UI
    end

    B_CCADB -->|"BuildStorePools (no OS store)"| PKI_POOL
    B_CDN -->|"NewCDNMatcher (LPM)"| CDN_ATTR
    B_CCADB -.->|"ccadb_sha256"| O_JSON
    B_CDN -.->|"cdn_cidrs_sha256"| O_JSON

    POOL --> SSRF
    PROBE_OUT -->|"PeerCerts, TLS13, LegacyTLS12, PQCStatus"| PKI_POOL
    PROBE_OUT -->|"pinned_ip, PeerCerts, Domain"| CDN_ATTR
    PROBE_OUT -->|"PQCStatus"| RETRY_GATE
    PKI_RULES -->|"p256_any_blocked"| RETRY_GATE

    RETRY_GATE -->|"No, healthy Pass 1"| CONVERGE
    RETRY_PASS --> CONVERGE
    CDN_OUT -->|"Edge vs Origin split"| CONVERGE

    style SG_TOP fill:transparent,stroke:#60a5fa,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_PROBE fill:transparent,stroke:#34d399,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_POST fill:transparent,stroke:#a78bfa,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_RETRY fill:transparent,stroke:#fb7185,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_SINK fill:transparent,stroke:#38bdf8,stroke-width:1.5px,stroke-dasharray:5 3
```

### Decision Trees & CycloneDX 1.7 Dependency Graph

How wire-level probe differences (`probe.go`), cross-signed multi-path X.509 verification (`pki.go`), and the CycloneDX 1.7 asset graph (`cbom.go`) resolve without opaque numeric scores:

```mermaid
flowchart LR
    classDef probe fill:#065f46,stroke:#34d399,stroke-width:2px,color:#ecfdf5
    classDef pki fill:#4c1d95,stroke:#a78bfa,stroke-width:2px,color:#f5f3ff
    classDef cbom fill:#0f4c81,stroke:#60a5fa,stroke-width:2px,color:#f8fafc
    classDef good fill:#14532d,stroke:#4ade80,stroke-width:2px,color:#f0fdf4
    classDef warn fill:#78350f,stroke:#fbbf24,stroke-width:2px,color:#fffbeb
    classDef bad fill:#7f1d1d,stroke:#f87171,stroke-width:2px,color:#fef2f2

    subgraph SG_KEX["A. Causal PQC Wire Classification — probe.go ClassifyPQC"]
        PA_PB["`Probe A Classical vs Probe B Hybrid
        Probes C and D skipped under --fast`"]:::probe
        PA_PB -->|"B negotiated PQ curve"| ST_PREF(["PQC_HYBRID_PREFERRED"]):::good
        PA_PB -->|"A failed and B failed"| ST_UNR(["UNREACHABLE_CONTROL_FAILED"]):::bad
        PA_PB -->|"A OK and B failed: Alert, Reset, Timeout, EOF"| ST_MTU(["PQC_MIDDLEBOX_OR_MTU_DROP"]):::bad
        PA_PB -->|"B negotiated TLS 1.2"| ST_12(["CLASSICAL_TLS12_ONLY"]):::bad
        PA_PB -->|"B classical TLS 1.3 and C strict-PQ OK"| ST_NP(["PQC_SUPPORTED_NOT_PREFERRED"]):::warn
        PA_PB -->|"B classical TLS 1.3 and C failed or skipped"| ST_13(["CLASSICAL_TLS13_ONLY"]):::warn
    end

    subgraph SG_P256["B. Multi-Path 2027 P-256 CA Evaluation — pki.go populateStoreVerdicts"]
        CHAINS["`All Verified Chains via leaf.Verify
        wirePool vs fullPool plus optional AIA`"]:::pki
        P_WIN["`Microsoft Store Feb 23
        ChainHasP256RootOnly`"]:::pki
        P_BRW["`Chrome, Edge, Firefox, Apple Mar 15
        ChainHasAnyP256CA`"]:::pki
        P_A15["`Apple Direct Issuer Jan 15
        chain 1 P-256 and notBefore on/after 2027-01-15`"]:::pki
        V_RES{"Tainted vs Untainted Paths"}:::pki

        CHAINS -->|"0 valid paths"| V_PRIV(["UNTRUSTED_OR_PRIVATE_PKI"]):::warn
        CHAINS --> P_WIN --> V_RES
        CHAINS --> P_BRW --> V_RES
        CHAINS --> P_A15 -->|"if triggered"| V_A15(["apple_jan15_signing_violation = true"]):::bad

        V_RES -->|"0 tainted chains"| V_CLN(["CLEAN_NON_P256_CA"]):::good
        V_RES -->|"At least 1 untainted cross-sign"| V_MIX(["CROSS_SIGN_SURVIVES_MIXED_PATHS"]):::warn
        V_RES -->|"All valid chains tainted"| V_BLK(["BLOCKED_P256_CA"]):::bad
    end

    subgraph SG_CBOM["C. CycloneDX 1.7 Asset Topology — cbom.go GenerateCBOM"]
        C_PROTO["`protocol: tls://host:443
        separate -tls12 component if Probe D OK`"]:::cbom
        C_COMB["`combiner: X25519MLKEM768
        NIST quantum level 3`"]:::cbom
        C_MLKEM["`ML-KEM-768
        family ML-KEM, level 3`"]:::cbom
        C_ECDH["`ECDH-X25519
        curve other/Curve25519, level 0`"]:::cbom
        C_AEAD["`AEAD and Hash
        IANA hex ID via tls.CipherSuites`"]:::cbom
        C_CERT["`certificate
        hashes: SHA-256 Raw DER
        fingerprint: SHA-256 RawTBSCertificate`"]:::cbom
        C_SIG["`signature
        ECDSA, RSASSA-PKCS1, RSASSA-PSS, EdDSA, ML-DSA`"]:::cbom
        C_SPKI["`related-crypto-material
        SPKI public key SHA-256`"]:::cbom

        C_PROTO -->|"cipherSuites.algorithms and dependsOn; tlsGroups names group"| C_COMB
        C_PROTO -->|"cipherSuites.algorithms"| C_AEAD
        C_PROTO -->|"relatedCryptographicAssets"| C_CERT
        C_COMB -->|"dependsOn"| C_MLKEM
        C_COMB -->|"dependsOn"| C_ECDH
        C_CERT -->|"dependsOn"| C_SIG
        C_CERT -->|"dependsOn"| C_SPKI
    end

    style SG_KEX fill:transparent,stroke:#34d399,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_P256 fill:transparent,stroke:#a78bfa,stroke-width:1.5px,stroke-dasharray:5 3
    style SG_CBOM fill:transparent,stroke:#60a5fa,stroke-width:1.5px,stroke-dasharray:5 3
```

---

## Causal TLS Probe Matrix

Before probing, `resolveCandidates` rejects literal IPs and `localhost`, enforces `ValidatePublicAddr` across all resolved addresses (skipping synthesized DNS64 `64:ff9b::/96` prefixes wrapping public IPv4 when IPv4 is selected), and re-validates the remote socket IP inside `net.Dialer.Control`. All probes target a single pinned IP (`pinned_ip`) with session tickets disabled (`SessionTicketsDisabled: true`) and a minimum `500ms` inter-probe spacing per host unless `--spacing 0s` is specified.

| Probe | TLS Versions | Offered Key Exchange Curves | Purpose |
| :--- | :--- | :--- | :--- |
| **Probe A** (`probe_a`) | TLS 1.2–1.3 | `X25519`, `CurveP256`, `CurveP384`, `CurveP521` | Classical baseline & IP pinning control |
| **Probe B** (`probe_b`) | TLS 1.2–1.3 | `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`), then classical curves | Hybrid KEM preference & split-ClientHello drop test |
| **Probe C** (`probe_c`) | TLS 1.3 only | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024` (`0x0202`) | Strict PQ support check to catch "Hybrid Theater" (skipped with `--fast`) |
| **Probe D** (`probe_d`) | TLS 1.2 only | `X25519`, `CurveP256`, `CurveP384`, `CurveP521` | Legacy TLS 1.2 downgrade surface check (skipped with `--fast`) |

`connSniffer` taps encrypted/plaintext TLS record and handshake layers to populate `wire`: `client_hello_bytes`, `retry_client_hello_bytes`, `multi_segment_client_hello` (`> 1460` bytes), `hello_retry_request`, `alert_received` (`alert_level`, `alert_desc`, `alert_name`), `non_tls_response`, and `failure_kind` (`TLS_ALERT`, `NON_TLS`, `TLS_ALERT_ENCRYPTED`, `TIMEOUT`, `TCP_RST`, `EOF_NO_ALERT`, `DIAL_ERROR`, `ERROR`).

### `pqc_kex_status` & `downgrade_surface` Enums

| Field | Enum Value | Meaning |
| :--- | :--- | :--- |
| `pqc_kex_status` | `PQC_HYBRID_PREFERRED` | Probe B negotiated a recognized PQ/hybrid group (`IsPQCurve`: `X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`) |
| `pqc_kex_status` | `PQC_SUPPORTED_NOT_PREFERRED` | Probe B chose a classical TLS 1.3 group, but strict-PQ Probe C succeeded with a PQ/hybrid group |
| `pqc_kex_status` | `CLASSICAL_TLS13_ONLY` | Both Probes A and B negotiated classical TLS 1.3; Probe C failed (or skipped in `--fast`) |
| `pqc_kex_status` | `CLASSICAL_TLS12_ONLY` | Probe B negotiated TLS 1.2 |
| `pqc_kex_status` | `PQC_MIDDLEBOX_OR_MTU_DROP` | Classical Probe A succeeded, while hybrid Probe B failed (timeout, TCP RST, EOF, or TLS alert) |
| `pqc_kex_status` | `UNREACHABLE_CONTROL_FAILED` | Both Probes A and B failed |
| `downgrade_surface` | `TLS13_ENFORCED_NO_TLS12` | No probe negotiated TLS 1.2 and Probe D (TLS 1.2-only) failed |
| `downgrade_surface` | `TLS12_FALLBACK_ACCEPTED` | Probe A, Probe B, or Probe D succeeded with TLS 1.2 |
| `downgrade_surface` | `NOT_TESTED_FAST_MODE` | TLS 1.2 not seen on A/B and Probe D was skipped under `--fast` |
| `downgrade_surface` | `UNKNOWN` | Target unreachable (`UNREACHABLE_CONTROL_FAILED`) |

---

## Multi-Program 2027 P-256 CA Distrust, `SC-081v3` & India Policy Checks

### Offline CCADB Pools & Multi-Path 2027 P-256 Verification

`sync-ccadb` fetches CCADB V5 (`AllCertificateRecordsCSVFormatV5`), decade PEM CSVs (`NotBeforeDecade=1990/2000/2010/2020`), and Mozilla's intermediate PEM CSV (`PublicAllIntermediateCertsWithPEMCSV`), verifying every PEM DER digest against its CSV SHA-256 fingerprint and filtering out `Revoked`, `Parent Cert Revoked`, and expired entries.

`AnalyzePKI` validates non-empty `DNSName` against isolated `Chrome`, `Apple`, `Microsoft`, and `Mozilla` `x509.CertPool` stores (never invoking `x509.SystemCertPool()`):

- **Wire-Only vs. Full-Pool Verification**: Compares server-sent intermediates (`peerCerts[1:]`) against the CCADB `IntermediatePool`. If wire verification fails and full-pool verification succeeds, `server_chain_incomplete` is marked `true`.
- **Bounded SSRF-Safe AIA Rescue (`--aia-fetch`)**: Only triggers when a store fails full-pool verification and `leaf.IssuingCertificateURL` is non-empty. Enforces `http`/`https` schemes without userinfo, `ValidatePublicAddr` in `Dialer.Control`, blocks `https->http` downgrades and `>3` redirects, caps at `3s` per request, depth `2`, `4` fetches, `65536` bytes (`64 KiB`) per response via `readLimitedBody`, `8` certs per payload, and skips non-CA certificates.
- **2027 Program Cutoffs & Store Fields**:
  - **`2027-01-15 UTC` (`apple_jan15_signing_violation`)**: `true` if any Apple-verified chain has an ECDSA P-256 issuing intermediate (`chain[1]`) and `leaf.NotBefore >= 2027-01-15T00:00:00Z`.
  - **`2027-02-23 UTC` (`windows_2027_02_23`)**: Evaluates Microsoft store with `ChainHasP256RootOnly` — tainted only when the trust anchor root uses ECDSA P-256 (`blocked_scope: "P256_ROOT_ONLY"`).
  - **`2027-03-15 UTC` (`chrome_2027_03_15`, `edge_2027_03_15`, `firefox_2027_03_15`, `apple_2027_03_15`)**: Evaluates each store with `ChainHasAnyP256CA` — tainted if any intermediate or root CA in the chain uses ECDSA P-256 (`blocked_scope`: `P256_ROOT_ONLY`, `P256_INTERMEDIATE`, or `P256_ROOT_AND_INTERMEDIATE`).
  - **Leaf P-256 Keys**: Recorded as `leaf_p256_advisory: true` only; leaf keys never trigger CA distrust verdicts.

| `P256ProgramVerdict` | Meaning |
| :--- | :--- |
| `UNTRUSTED_OR_PRIVATE_PKI` | Zero valid chains built to that trust store (`SC-081v3` returns `NOT_APPLICABLE_PRIVATE_PKI`) |
| `CLEAN_NON_P256_CA` | All valid chains contain zero tainted P-256 CA certs under that store's rule |
| `CROSS_SIGN_SURVIVES_MIXED_PATHS` | At least one tainted chain and at least one untainted cross-signed chain both verify |
| `BLOCKED_P256_CA` | All valid chains are tainted under that store's rule (`p256_any_blocked: true` triggers confirmation retry in `scan`) |

### CA/Browser Forum Ballot `SC-081v3`

`EvalSC081v3` computes inclusive-second validity `validity_inclusive_seconds = (notAfter.Unix() - notBefore.Unix()) + 1` (clamped to `-1` with anomaly `INVERTED_CERT_VALIDITY` when `notAfter < notBefore`) and evaluates `notBefore` (UTC) against the stepped cap schedule:

| `notBefore` UTC Window | MUST Cap (`applicable_cap_days`) | SHOULD Buffer |
| :--- | :--- | :--- |
| `< 2026-03-15T00:00:00Z` | `398` days | `397` days |
| `2026-03-15T00:00:00Z` .. `< 2027-03-15T00:00:00Z` | `200` days | `199` days |
| `2027-03-15T00:00:00Z` .. `< 2029-03-15T00:00:00Z` | `100` days | `99` days |
| `>= 2029-03-15T00:00:00Z` | `47` days | `46` days |

- `sc081_compliance`: `NOT_APPLICABLE_PRIVATE_PKI`, `COMPLIANT_WITH_ISSUANCE_TIER`, `EXCEEDS_SHOULD_BUFFER`, or `VIOLATES_MUST_CAP`.
- `lifecycle_agility_tier`: `NOT_APPLICABLE_PRIVATE_PKI`, `READY_FOR_47D` (`<= 47d`), `READY_FOR_100D` (`<= 100d`), or `MANUAL_RISK_GT_100D` (`> 100d`).
- `near_cutoff_backdate_note`: Populated when `notBefore` lies within 48 hours prior to the `2026-03-15`, `2027-03-15`, or `2029-03-15` cutoffs.

### India CCA §3.4 & CERT-In `CIAD-2026-0063` Scoping

- `cca_sec34_tls13_status` is evaluated **strictly for `cohort == "india_cca_licensed_cas"`** (`COMPLIANT_TLS13`, `NON_COMPLIANT_NO_TLS13`, or `UNKNOWN` when unreachable). All other cohorts receive `NOT_APPLICABLE`.
- `certin_ciad_2026_0063_notes` emits non-statutory advisory strings for classical KEX transition toward hybrid ML-KEM (`X25519MLKEM768`), TLS 1.2 fallback hardening, and P-256 leaf key migration.

---

## 5-Signal CDN Edge vs. Origin Attribution & Split Reporting

`AnalyzeCDN` evaluates five signals against the pinned IP and target hostname:

1. **`cidr` (Tier 1)**: Longest-prefix IPv4/IPv6 CIDR match against `data/cdn-cidrs.json` (synced from Cloudflare `ips-v4`/`ips-v6`, AWS CloudFront `ip-ranges.json`, and Fastly `public-ip-list`).
2. **`cymru_asn` (Tier 1 CDN / Tier 2 Cloud)**: Team Cymru DNS TXT lookup (`origin.asn.cymru.com` / `origin6.asn.cymru.com`) mapped to Cloudflare, Fastly, Akamai (Tier 1), or AWS, Google, Microsoft (Tier 2).
3. **`cname` (Tier 1)**: DNS CNAME suffix boundary matching (`cloudflare.net`, `cdn.cloudflare.net`, `cloudfront.net`, `akamaiedge.net`, `edgekey.net`, `edgesuite.net`, `akamai.net`, `akam.net`, `fastly.net`, `fastlylb.net`, `azurefd.net`, `impervadns.net`).
4. **`http_header` (Tier 1 / Tier 2)**: Direct pinned-IP HTTPS `HEAD /` with SNI and redirects disabled (omitted if `--no-http` is set), inspecting `Cf-Ray`, `Cf-Cache-Status`, `X-Amz-Cf-Id`, `X-Amz-Cf-Pop`, `Akamai-Grn`, `Akamai-Cache-Status`, `X-Akamai-Transformed`, `X-Fastly-Request-Id`, `X-Azure-Ref`, `X-Iinfo`, `Via`, `X-Served-By` (promoted to Tier 1 only when corroborated by non-`cert_meta` Fastly signals), and `Server`.
5. **`cert_meta` (Tier 2 only)**: Corroborating leaf/intermediate organization, CN, or SAN fields.

| `termination_layer` | `origin_pqc_visibility` | Rule |
| :--- | :--- | :--- |
| `EDGE_CDN_TERMINATED` | `MASKED_BY_CDN_EDGE` | Any CDN provider has `>= 1` Tier-1 signal or `>= 2` Tier-2 signals |
| `CLOUD_IAAS_OR_LB` | `CLOUD_LB_TERMINATED` | No CDN match, and AWS/Google/Microsoft signal present |
| `ORIGIN_OR_SELF_HOSTED` | `DIRECT_ORIGIN_OBSERVED` | No CDN or cloud LB attribution signals |

`scan` writes dual aggregations in `summary`: `summary.overall` and `summary.by_cohort[cohort].overall` include all scanned targets, while `summary.non_cdn_origin` and `summary.by_cohort[cohort].non_cdn_origin` exclude targets classified as `EDGE_CDN_TERMINATED`.

---

## CycloneDX 1.7 (ECMA-424 2nd Edition) CBOM Export

`GenerateCBOM` emits a schema-conformant CycloneDX 1.7 document (`$schema: "https://cyclonedx.org/schema/bom-1.7.schema.json"`, `bomFormat: "CycloneDX"`, `specVersion: "1.7"`) without deprecated CycloneDX 1.6 keys:

- **TBS vs. Raw Certificate Digests**: Each certificate component (`crypto/cert/sha256-<hex>`) stores the full DER digest in `hashes[0]` (`SHA-256` of `Raw`) and the To-Be-Signed digest in `cryptoProperties.certificateProperties.fingerprint` (`SHA-256` of `RawTBSCertificate`), linked via `relatedCryptographicAssets` to its signature algorithm and SPKI public key (`related-crypto-material`).
- **Cipher Suites & `tlsGroups`**: Negotiated cipher suites map via `tls.CipherSuites()` / `tls.InsecureCipherSuites()` to IANA 2-byte `identifiers`, constituent AEAD and hash algorithms, and `cipherSuites[].tlsGroups`.
- **Hybrid Combiner Graph**: Hybrid KEX groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) emit a `primitive: "combiner"` component (`nistQuantumSecurityLevel: 3` or `5`) with `dependencies` edges to constituent `ML-KEM` and `ECDH` (`nistQuantumSecurityLevel: 0`) components.
- **Deduplication & Unreachable Auditability**: Shared certificates, keys, and algorithms are deduplicated by `bom-ref` and sorted deterministically; unreachable hosts still emit a `protocol` component carrying `pqc-pki-obs:*` properties.

---

## Reproducible CLI Quickstart

### 1. Build Static Binary (`CGO_ENABLED=0`)

```powershell
# Windows PowerShell
$env:CGO_ENABLED="0"
go build -o pqc-pki-obs.exe .
```

```bash
# Linux / macOS
CGO_ENABLED=0 go build -o pqc-pki-obs .
```

*(Every command below also works via `go run . <subcommand> ...`.)*

### 2. Sync Offline CCADB & CDN Reference Bundles (`sync-ccadb`)

```bash
./pqc-pki-obs sync-ccadb --out data/ccadb-bundle.json --cdn-out data/cdn-cidrs.json
```

Flags:
- `--out <path>`: CCADB bundle output path (required, must differ from `--cdn-out`).
- `--cdn-out <path>`: CDN CIDRs bundle output path (required).
- `--timeout <dur>`: Overall sync timeout (default `120s`).

### 3. Inspect a Single Domain (`check`)

```bash
./pqc-pki-obs check --ccadb data/ccadb-bundle.json --cdn-cidrs data/cdn-cidrs.json --cbom runs/check-cbom.json pq.cloudflareresearch.com
```

Trimmed excerpt from live run (`2026-12-29` UTC) showing why separating probe telemetry, multi-path CCADB verification, and CDN attribution matters on a single endpoint:

```json
{
  "host": "pq.cloudflareresearch.com",
  "pqc_kex_status": "PQC_HYBRID_PREFERRED",
  "negotiated_group_name": "X25519MLKEM768",
  "downgrade_surface": "TLS12_FALLBACK_ACCEPTED",
  "probe_b": { "wire": { "client_hello_bytes": 1541, "multi_segment_client_hello": true } },
  "pki": {
    "leaf_issuer": "CN=WE1,O=Google Trust Services,C=US",
    "windows_2027_02_23": "CROSS_SIGN_SURVIVES_MIXED_PATHS",
    "chrome_2027_03_15": "BLOCKED_P256_CA",
    "edge_2027_03_15": "BLOCKED_P256_CA",
    "firefox_2027_03_15": "BLOCKED_P256_CA",
    "apple_2027_03_15": "BLOCKED_P256_CA",
    "sc081_compliance": "COMPLIANT_WITH_ISSUANCE_TIER"
  },
  "cdn": { "termination_layer": "EDGE_CDN_TERMINATED", "origin_pqc_visibility": "MASKED_BY_CDN_EDGE", "attributed_provider": "cloudflare" }
}
```

Flags:
- `--timeout <dur>` (default `8s`)
- `--fast` (default `false`, skip Probes C and D)
- `--ipv6` (default `false`, probe IPv6 instead of IPv4)
- `--alpn <list>` (default `h2,http/1.1`)
- `--ccadb <path>` (optional; enables offline `PKIResult` evaluation)
- `--cdn-cidrs <path>` (optional; enables `CDNResult` attribution)
- `--cbom <path>` (optional; writes a CycloneDX 1.7 CBOM JSON file)
- `--aia-fetch` (default `false`, enable bounded AIA intermediate fetching)
- `--no-http` (default `false`, skip HTTP `HEAD` probe during CDN attribution)
- `--redact-edge-pop` (default `false`, mask Anycast edge PoP codes in HTTP header evidence)
- `--cohort <name>` (optional cohort label passed to PKI evaluation)

### 4. Run a Cohort Scan (`scan`)

Prepare a CSV with `domain,cohort` columns (see [`targets.csv`](targets.csv) and [`targets.example.csv`](targets.example.csv)) and run:

```bash
./pqc-pki-obs scan --targets targets.csv --aia-fetch --redact-edge-pop
```

Default flags:
- `--targets <csv>`: Target cohorts CSV path (required).
- `--exclude <path>`: Exclusion list (default `exclude.txt`).
- `--ccadb <path>`: CCADB JSON bundle path (default `data/ccadb-bundle.json`).
- `--cdn-cidrs <path>`: CDN CIDRs JSON bundle path (default `data/cdn-cidrs.json`).
- `--out-jsonl <path>`: Streaming per-target JSONL output (default `runs/latest.jsonl`).
- `--out-json <path>`: Aggregate dashboard report output (default `web/data/latest.json`).
- `--out-cbom <path>`: Aggregate CycloneDX 1.7 CBOM output (default `web/data/cbom.json`).
- `--workers <n>`: Concurrent worker count in `1..32` (default `10`).
- `--timeout <dur>`: Per-probe timeout (default `8s`).
- `--spacing <dur>`: Inter-probe delay per host (default `500ms`).
- `--retry-wait <dur>`: Wait before confirmation retry pass (default `30s`).
- `--fast`, `--ipv6`, `--aia-fetch`, `--no-http`, `--redact-edge-pop`, `--alpn` (defaults: `false`, `false`, `false`, `false`, `false`, `h2,http/1.1`).

### 5. View the Static Dashboard

Visit the deployed GitHub Pages observatory at [`https://pushkarreddyy.github.io/pqc-pki-obs/`](https://pushkarreddyy.github.io/pqc-pki-obs/), or serve `web/` locally over HTTP using any static file server (browsers block relative `fetch("./data/latest.json")` over `file://`):

```bash
python -m http.server 8080 --directory web   # or python3
```

Open `http://localhost:8080/` in a browser after running `scan` so `web/data/latest.json` and `web/data/cbom.json` exist.

### 6. Run Tests

Offline unit and local loopback integration tests:

```bash
CGO_ENABLED=0 go test ./...
```

Opt-in live network validation tests ([`live_test.go`](live_test.go); uses `data/ccadb-bundle.json` and `data/cdn-cidrs.json` when present):

```bash
CGO_ENABLED=0 go test -tags=live -v ./...
```

---

## Scope, Known Limitations & Opt-Out / Re-Scan Policy

### Safeguards & Measurement Scope

- **Single Port (`443`)**: `check` and `scan` probe HTTPS/TLS on TCP port `443` only; non-443 endpoints, QUIC/HTTP3, and client-certificate mTLS servers are out of scope.
- **Per-Host Concurrency & Spacing**: `scan` deduplicates domains per run (`Max 1` host pipeline in flight per domain), bounds total workers to `1..32`, and spaces Probes `A`–`D` (`500ms` default).
- **`2x` Confirmation Retry**: Targets yielding `UNREACHABLE_CONTROL_FAILED`, `PQC_MIDDLEBOX_OR_MTU_DROP`, or `P256AnyBlocked` (`BLOCKED_P256_CA` in any store) in Pass 1 are re-probed once after `--retry-wait` (`30s` default) to separate transient network loss from reproducible drops (`retry_attempted`, `retry_confirmed`, `retry_reason`).
- **Certificate Verification Note**: Handshakes set `InsecureSkipVerify: true` solely to capture expired, mismatched, or private-PKI leaf chains for deterministic offline verification against `StorePools`.
- **Network Vantage Dependency**: Active probe outcomes reflect the observer's network path; ISP/DPI drops and Anycast CDN PoP routing vary by vantage point.
- **CDN CIDR Coverage**: Synchronized CIDR lists cover Cloudflare, AWS CloudFront, and Fastly; Akamai, Azure Front Door, and Imperva are attributed via ASN, CNAME, HTTP headers, and certificate metadata.

### Opt-Out & Post-Remediation Re-Scan

Domain exclusions are configured in [`exclude.txt`](exclude.txt) using case-insensitive exact hostnames (`example.com`) or leading-dot wildcard suffixes (`.example.com`). Excluded domains are skipped before any DNS or TLS dial and counted in `provenance.targets_excluded`.

Domain owners or authorized administrators requesting addition to [`exclude.txt`](exclude.txt) or a post-remediation verification re-scan can submit [`.github/ISSUE_TEMPLATE/opt-out-or-rescan.yml`](.github/ISSUE_TEMPLATE/opt-out-or-rescan.yml).

---

## Contributing, Security & License

- **License**: [MIT](LICENSE)
- **Security Policy & Safeguards**: [SECURITY.md](SECURITY.md)
- **Contributor Guidelines**: [CONTRIBUTING.md](CONTRIBUTING.md)
