"""Cryptographic risk catalog and canonical finding data structures."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


ALGO_CATALOG: dict[str, dict[str, Any]] = {
    "MD5": {
        "family": "Hash",
        "primitive": "hash",
        "oid": "1.2.840.113549.2.5",
        "classical_bits": 0,
        "nist_quantum_level": 0,
        "quantum_risk": "Weak Classical (Immediate)",
        "remediation": "Replace MD5 immediately with SHA-256 or SHA3-256.",
    },
    "SHA-1": {
        "family": "Hash",
        "primitive": "hash",
        "oid": "1.3.14.3.2.26",
        "classical_bits": 0,
        "nist_quantum_level": 0,
        "quantum_risk": "Weak Classical (Immediate)",
        "remediation": "Replace SHA-1 with SHA-256 or SHA3-256.",
    },
    "SHA-256": {
        "family": "Hash",
        "primitive": "hash",
        "oid": "2.16.840.1.101.3.4.2.1",
        "classical_bits": 256,
        "nist_quantum_level": 1,
        "quantum_risk": "Quantum-Resistant (Grover-Safe)",
        "remediation": "Acceptable for post-quantum transition; consider SHA-384/SHA3-256 for high-assurance.",
    },
    "AES-256-GCM": {
        "family": "Symmetric AEAD",
        "primitive": "ae",
        "oid": "2.16.840.1.101.3.4.1.46",
        "classical_bits": 256,
        "nist_quantum_level": 1,
        "quantum_risk": "Quantum-Resistant (Grover-Safe)",
        "remediation": "Maintain unique 96-bit nonces per key; safe against Grover's algorithm.",
    },
    "RSA-2048": {
        "family": "Asymmetric",
        "primitive": "pke",
        "oid": "1.2.840.113549.1.1.1",
        "classical_bits": 112,
        "nist_quantum_level": 0,
        "quantum_risk": "Quantum-Vulnerable (Shor)",
        "remediation": "Migrate key exchange to ML-KEM-768 (FIPS 203) and signatures to ML-DSA-65 (FIPS 204).",
    },
    "ECDSA-P256": {
        "family": "Asymmetric",
        "primitive": "signature",
        "oid": "1.2.840.10045.4.3.2",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_risk": "Quantum-Vulnerable (Shor)",
        "remediation": "Plan hybrid migration to ECDSA + ML-DSA-65 (FIPS 204).",
    },
    "X25519": {
        "family": "Key Exchange",
        "primitive": "key-agree",
        "oid": "1.3.101.110",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_risk": "Quantum-Vulnerable (Shor)",
        "remediation": "Upgrade TLS 1.3 groups to hybrid X25519MLKEM768.",
    },
    "X25519MLKEM768": {
        "family": "Hybrid PQC KEM",
        "primitive": "kem",
        "oid": "1.3.6.1.4.1.2.267.12.6.5",
        "classical_bits": 128,
        "nist_quantum_level": 3,
        "quantum_risk": "Post-Quantum Ready (Hybrid)",
        "remediation": "Compliant with NIST FIPS 203 hybrid deployment best practices.",
    },
    "ML-KEM-768": {
        "family": "PQC KEM",
        "primitive": "kem",
        "oid": "2.16.840.1.101.3.4.4.2",
        "classical_bits": 192,
        "nist_quantum_level": 3,
        "quantum_risk": "Post-Quantum Ready (NIST FIPS 203)",
        "remediation": "Compliant with NIST FIPS 203.",
    },
    "ML-DSA-65": {
        "family": "PQC Signature",
        "primitive": "signature",
        "oid": "2.16.840.1.101.3.4.3.18",
        "classical_bits": 192,
        "nist_quantum_level": 3,
        "quantum_risk": "Post-Quantum Ready (NIST FIPS 204)",
        "remediation": "Compliant with NIST FIPS 204.",
    },
}


@dataclass
class CryptoFinding:
    algorithm: str
    layer: str  # "Source Code" | "Certificate" | "Network TLS"
    location: str  # canonical path:line or host:port
    tools: list[str] = field(default_factory=list)
    pqc_policy: str | None = None
    evidence: str = ""

    def dedup_key(self) -> tuple[str, str, str]:
        return (self.algorithm.upper(), self.layer, self.location)

    def to_dict(self) -> dict[str, Any]:
        meta = ALGO_CATALOG.get(self.algorithm, {})
        d = asdict(self)
        d.update(
            {
                "family": meta.get("family", "Unknown"),
                "primitive": meta.get("primitive", "other"),
                "oid": meta.get("oid", ""),
                "nist_quantum_level": meta.get("nist_quantum_level", 0),
                "quantum_risk": meta.get("quantum_risk", "Unknown"),
                "remediation": meta.get("remediation", "Review cryptographic usage."),
            }
        )
        return d
