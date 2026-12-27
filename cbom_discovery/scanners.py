"""Multi-layer cryptographic discovery scanners: Python AST, JS regex, and 5-tier OpenSSL 3.5 PQC probing."""

from __future__ import annotations

import ast
import concurrent.futures
import re
import subprocess
from pathlib import Path

from .catalog import CryptoFinding


PY_HASH_PATTERNS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
}

JS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"createHash\(\s*['\"]md5['\"]\s*\)", re.IGNORECASE), "MD5"),
    (re.compile(r"createHash\(\s*['\"]sha1['\"]\s*\)", re.IGNORECASE), "SHA-1"),
    (re.compile(r"createHash\(\s*['\"]sha256['\"]\s*\)", re.IGNORECASE), "SHA-256"),
    (re.compile(r"createCipheriv\(\s*['\"]aes-256-gcm['\"]", re.IGNORECASE), "AES-256-GCM"),
    (re.compile(r"generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]", re.IGNORECASE), "RSA-2048"),
]


def scan_python_file(path: Path) -> list[CryptoFinding]:
    """Static AST scanner for cryptographic primitives in Python source files."""
    src = path.read_text(encoding="utf-8", errors="ignore")
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError:
        return []

    findings: list[CryptoFinding] = []
    canonical = str(path.resolve())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            low = func_name.lower()
            if low in PY_HASH_PATTERNS:
                findings.append(
                    CryptoFinding(
                        algorithm=PY_HASH_PATTERNS[low],
                        layer="Source Code",
                        location=f"{canonical}:{node.lineno}",
                        tools=["python-ast"],
                        evidence=f"AST call `{func_name}()` at line {node.lineno}",
                    )
                )
            elif func_name == "AESGCM":
                findings.append(
                    CryptoFinding(
                        algorithm="AES-256-GCM",
                        layer="Source Code",
                        location=f"{canonical}:{node.lineno}",
                        tools=["python-ast"],
                        evidence=f"AST call `AESGCM()` at line {node.lineno}",
                    )
                )
            elif func_name == "generate_private_key":
                findings.append(
                    CryptoFinding(
                        algorithm="RSA-2048",
                        layer="Source Code",
                        location=f"{canonical}:{node.lineno}",
                        tools=["python-ast"],
                        evidence=f"AST call `generate_private_key()` at line {node.lineno}",
                    )
                )
    return findings


def scan_js_file(path: Path) -> list[CryptoFinding]:
    """Static regex scanner for Node.js/JavaScript crypto usage."""
    findings: list[CryptoFinding] = []
    canonical = str(path.resolve())
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        for pat, algo in JS_PATTERNS:
            if pat.search(line):
                findings.append(
                    CryptoFinding(
                        algorithm=algo,
                        layer="Source Code",
                        location=f"{canonical}:{lineno}",
                        tools=["js-scanner"],
                        evidence=line.strip(),
                    )
                )
    return findings


def scan_directory(root: Path, max_workers: int = 4) -> list[CryptoFinding]:
    """Scan a directory tree in parallel for Python and JavaScript cryptographic usages."""
    files = [
        p
        for p in root.rglob("*")
        if p.is_file() and p.suffix in {".py", ".js", ".ts"} and ".venv" not in p.parts
    ]
    raw: list[CryptoFinding] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [
            pool.submit(scan_python_file if p.suffix == ".py" else scan_js_file, p)
            for p in files
        ]
        for fut in concurrent.futures.as_completed(futs):
            raw.extend(fut.result())
    return deduplicate_findings(raw)


def deduplicate_findings(findings: list[CryptoFinding]) -> list[CryptoFinding]:
    """Canonical cross-tool deduplication merging provenance from multiple scanners."""
    merged: dict[tuple[str, str, str], CryptoFinding] = {}
    for f in findings:
        key = f.dedup_key()
        if key not in merged:
            merged[key] = CryptoFinding(
                algorithm=f.algorithm,
                layer=f.layer,
                location=f.location,
                tools=sorted(set(f.tools)),
                pqc_policy=f.pqc_policy,
                evidence=f.evidence,
            )
        else:
            existing = merged[key]
            existing.tools = sorted(set(existing.tools) | set(f.tools))
            if f.pqc_policy and not existing.pqc_policy:
                existing.pqc_policy = f.pqc_policy
    return list(merged.values())


def classify_5tier_pqc_policy(
    pq_only_ok: bool,
    hybrid_ok: bool,
    classical_only_ok: bool,
    hybrid_preferred: bool,
) -> str:
    """Classify a TLS 1.3 endpoint into a 5-tier PQC deployment policy."""
    if pq_only_ok and not classical_only_ok and not hybrid_ok:
        return "PQ-only"
    if hybrid_ok and not classical_only_ok:
        return "Hybrid-only"
    if hybrid_ok and classical_only_ok and hybrid_preferred:
        return "Hybrid-preferred"
    if hybrid_ok and classical_only_ok and not hybrid_preferred:
        return "Client-driven"
    return "Classical-only"


def probe_tls_pqc_5tier(host: str, port: int = 443, timeout_s: int = 5) -> CryptoFinding:
    """Active 5-tier TLS 1.3 PQC policy probe using OpenSSL 3.5 s_client."""

    def _run_group(groups: str) -> tuple[bool, str]:
        cmd = [
            "openssl",
            "s_client",
            "-connect",
            f"{host}:{port}",
            "-servername",
            host,
            "-tls1_3",
            "-groups",
            groups,
            "-brief",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=b"",
                capture_output=True,
                timeout=timeout_s,
                check=False,
            )
            out = (proc.stdout + proc.stderr).decode("utf-8", errors="ignore")
            ok = proc.returncode == 0 and ("TLSv1.3" in out or "Protocol version: TLSv1.3" in out)
            return ok, out
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False, ""

    pq_only_ok, _ = _run_group("MLKEM768")
    hybrid_ok, hybrid_out = _run_group("X25519MLKEM768")
    classical_ok, _ = _run_group("X25519")
    pref_ok, pref_out = _run_group("X25519:X25519MLKEM768")
    hybrid_preferred = pref_ok and ("MLKEM" in pref_out)

    policy = classify_5tier_pqc_policy(pq_only_ok, hybrid_ok, classical_ok, hybrid_preferred)
    algo = "X25519MLKEM768" if (hybrid_ok or pq_only_ok) else "X25519"
    return CryptoFinding(
        algorithm=algo,
        layer="Network TLS",
        location=f"{host}:{port}",
        tools=["openssl-3.5-pqc"],
        pqc_policy=policy,
        evidence=f"5-tier PQC probe -> {policy}",
    )
