"""CycloneDX v1.6 Cryptography Bill of Materials (CBOM) JSON exporter."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .catalog import ALGO_CATALOG, CryptoFinding


def export_cyclonedx_v16(findings: list[CryptoFinding], target_name: str = "scanned-target") -> dict[str, Any]:
    """Generate a CycloneDX v1.6 CBOM document from deduplicated cryptographic findings."""
    components: list[dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        meta = ALGO_CATALOG.get(f.algorithm, {})
        props = [
            {"name": "cbom:layer", "value": f.layer},
            {"name": "cbom:location", "value": f.location},
            {"name": "cbom:tools", "value": ",".join(f.tools)},
            {"name": "cbom:quantum_risk", "value": meta.get("quantum_risk", "Unknown")},
        ]
        if f.pqc_policy:
            props.append({"name": "cbom:pqc_policy", "value": f.pqc_policy})

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-asset-{idx}",
                "name": f.algorithm,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": meta.get("primitive", "other"),
                        "classicalSecurityLevel": meta.get("classical_bits", 0),
                        "nistQuantumSecurityLevel": meta.get("nist_quantum_level", 0),
                    },
                    "oid": meta.get("oid", ""),
                },
                "properties": props,
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": target_name},
        },
        "components": components,
    }
