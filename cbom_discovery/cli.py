"""CLI entrypoint for cbom-pqc-discovery."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .cbom import export_cyclonedx_v16, validate_cyclonedx_v16
from .scanners import probe_tls_pqc_5tier, scan_directory


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-Layer Cryptographic Discovery, 5-Tier PQC Probing & CycloneDX v1.6 CBOM Exporter"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan_p = sub.add_parser("scan-dir", help="Scan source directory and emit schema-validated CycloneDX v1.6 CBOM")
    scan_p.add_argument("path", type=Path)
    scan_p.add_argument("--out", type=Path, default=None)

    val_p = sub.add_parser("validate", help="Validate an existing CycloneDX v1.6 CBOM JSON file against the JSON Schema")
    val_p.add_argument("cbom_file", type=Path)

    probe_p = sub.add_parser("probe-pqc", help="Run 5-tier active OpenSSL 3.5 PQC policy probe")
    probe_p.add_argument("host", type=str)
    probe_p.add_argument("--port", type=int, default=443)

    args = parser.parse_args()
    if args.cmd == "scan-dir":
        findings = scan_directory(args.path)
        doc = export_cyclonedx_v16(findings, target_name=args.path.name, validate=True)
        text = json.dumps(doc, indent=2)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"Wrote schema-validated CycloneDX v1.6 CBOM ({len(findings)} assets) to {args.out}")
        else:
            print(text)
    elif args.cmd == "validate":
        doc = json.loads(args.cbom_file.read_text(encoding="utf-8"))
        validate_cyclonedx_v16(doc)
        print(f"VALID CycloneDX v1.6 CBOM ({len(doc.get('components', []))} assets): {args.cbom_file}")
    elif args.cmd == "probe-pqc":
        finding = probe_tls_pqc_5tier(args.host, args.port)
        print(json.dumps(finding.to_dict(), indent=2))


if __name__ == "__main__":
    main()
