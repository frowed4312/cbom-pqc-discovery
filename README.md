# `cbom-pqc-discovery` — Multi-Layer Cryptographic Discovery & 5-Tier PQC Probing

[![CI](https://github.com/frowed4312/cbom-pqc-discovery/actions/workflows/ci.yml/badge.svg)](https://github.com/frowed4312/cbom-pqc-discovery/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

A clean-room, open-source Python CLI and modular discovery engine for generating **JSON Schema-validated CycloneDX v1.6 Cryptography Bills of Materials (CBOM)** across source code (Python AST, JavaScript/TypeScript) and TLS 1.3 endpoints via **5-tier active OpenSSL 3.5 PQC policy probing**.

## Capabilities
- **Static Source Discovery:** Parallel Python AST and JavaScript/TypeScript cryptographic primitive detection (`MD5`, `SHA-1`, `SHA-256`, `AES-256-GCM`, `RSA`).
- **5-Tier Active PQC Policy Classifier:** Classifies TLS 1.3 endpoints into `PQ-only`, `Hybrid-only`, `Hybrid-preferred`, `Client-driven`, or `Classical-only` using `OpenSSL 3.5` (`MLKEM768`, `X25519MLKEM768`, `X25519`).
- **Canonical Cross-Tool Deduplication:** Merges duplicate findings across scanners while preserving multi-tool provenance.
- **Schema-Validated CycloneDX v1.6 CBOM Export:** Outputs standardized `cryptographic-asset` JSON components with OIDs, NIST quantum security levels, and remediation guidance — automatically validated against a strict Draft 2020-12 JSON Schema (`cbom_discovery/schemas/cyclonedx-1.6-cbom.schema.json`) using `jsonschema`.

## Quickstart
```bash
python3 -m pip install -r requirements.txt
python3 -m pytest -v
python3 -m cbom_discovery.cli scan-dir fixtures/ --out /tmp/cbom.json
python3 -m cbom_discovery.cli validate /tmp/cbom.json
```

### Docker
```bash
docker build -t cbom-pqc-discovery .
docker run --rm cbom-pqc-discovery scan-dir fixtures/
```
