"""Unit tests for cbom-pqc-discovery scanners, deduplication, 5-tier PQC classifier, and CycloneDX v1.6 export."""

from pathlib import Path

from cbom_discovery.catalog import CryptoFinding
from cbom_discovery.cbom import export_cyclonedx_v16
from cbom_discovery.scanners import (
    classify_5tier_pqc_policy,
    deduplicate_findings,
    scan_directory,
)


def test_scan_synthetic_fixtures_detects_python_and_js() -> None:
    fixtures = Path(__file__).resolve().parent.parent / "fixtures"
    findings = scan_directory(fixtures)
    algos = {f.algorithm for f in findings}
    assert {"MD5", "SHA-256", "SHA-1", "AES-256-GCM"}.issubset(algos)


def test_canonical_deduplication_merges_multi_tool_provenance() -> None:
    f1 = CryptoFinding(algorithm="MD5", layer="Source Code", location="/app/a.py:10", tools=["python-ast"])
    f2 = CryptoFinding(algorithm="MD5", layer="Source Code", location="/app/a.py:10", tools=["cdxgen"])
    merged = deduplicate_findings([f1, f2])
    assert len(merged) == 1
    assert merged[0].tools == ["cdxgen", "python-ast"]


def test_5tier_pqc_policy_classification() -> None:
    assert classify_5tier_pqc_policy(True, False, False, False) == "PQ-only"
    assert classify_5tier_pqc_policy(False, True, False, False) == "Hybrid-only"
    assert classify_5tier_pqc_policy(False, True, True, True) == "Hybrid-preferred"
    assert classify_5tier_pqc_policy(False, True, True, False) == "Client-driven"
    assert classify_5tier_pqc_policy(False, False, True, False) == "Classical-only"


def test_cyclonedx_v16_export_schema() -> None:
    fixtures = Path(__file__).resolve().parent.parent / "fixtures"
    findings = scan_directory(fixtures)
    cbom = export_cyclonedx_v16(findings, target_name="synthetic-fixtures")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == len(findings)
    for comp in cbom["components"]:
        assert comp["type"] == "cryptographic-asset"
        assert "cryptoProperties" in comp
