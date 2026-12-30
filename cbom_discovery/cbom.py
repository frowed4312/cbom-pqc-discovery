"""CycloneDX v1.6 Cryptography Bill of Materials (CBOM) JSON exporter & schema validator."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from .catalog import ALGO_CATALOG, CryptoFinding

SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "cyclonedx-1.6-cbom.schema.json"


@lru_cache(maxsize=1)
def load_cyclonedx_v16_schema() -> dict[str, Any]:
    """Load the bundled CycloneDX v1.6 CBOM JSON Schema."""
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_cyclonedx_v16(doc: dict[str, Any]) -> None:
    """Validate a CBOM document against the CycloneDX v1.6 CBOM JSON Schema.

    Raises jsonschema.ValidationError if the document does not conform.
    """
    validator = Draft202012Validator(load_cyclonedx_v16_schema())
    validator.validate(doc)


def export_cyclonedx_v16(
    findings: list[CryptoFinding],
    target_name: str = "scanned-target",
    validate: bool = True,
) -> dict[str, Any]:
    """Generate (and optionally JSON-Schema-validate) a CycloneDX v1.6 CBOM document."""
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

    doc = {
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
    if validate:
        validate_cyclonedx_v16(doc)
    return doc
