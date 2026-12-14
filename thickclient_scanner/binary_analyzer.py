"""Static PE, ELF, Electron, .NET, and thick-client configuration security analyzer."""

import json
import re
import struct
from pathlib import Path
from typing import Any

IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040  # ASLR
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100      # DEP / NX
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000       # Control Flow Guard

SECRET_CONFIG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Connection String Password", re.compile(r"(?:Password|Pwd)\s*=\s*[^;\s\"']{4,}", re.IGNORECASE)),
    ("Hardcoded API / Client Secret", re.compile(r"""(?:api_key|client_secret|private_key)\s*[:=]\s*["'][^"']{8,}["']""", re.IGNORECASE)),
    ("Insecure Named Pipe / IPC ACL Pattern", re.compile(r"CreateNamedPipe|PIPE_ACCESS_DUPLEX", re.IGNORECASE)),
)


def inspect_pe_headers(binary_path: Path) -> list[dict[str, Any]]:
    """Inspect Windows PE header flags (ASLR, DEP/NX, CFG, Authenticode) safely without executing."""
    data = binary_path.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        return []

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return []

    opt_offset = pe_offset + 24
    if opt_offset + 2 > len(data):
        return []
    magic = struct.unpack_from("<H", data, opt_offset)[0]
    is_pe32_plus = magic == 0x020B

    dll_char_offset = opt_offset + 70
    if dll_char_offset + 2 > len(data):
        return []
    dll_chars = struct.unpack_from("<H", data, dll_char_offset)[0]

    findings: list[dict[str, Any]] = []
    if not (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE):
        findings.append(
            {
                "title": "PE Binary Missing ASLR (DYNAMIC_BASE)",
                "description": f"{binary_path.name} does not set IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.",
                "severity": "medium",
                "url_or_component": str(binary_path),
                "cwe": "CWE-119",
                "confidence": 95.0,
                "scanner_source": "pe_static",
                "analysis_mode": "static_analysis",
            }
        )
    if not (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT):
        findings.append(
            {
                "title": "PE Binary Missing DEP/NX (NX_COMPAT)",
                "description": f"{binary_path.name} does not set IMAGE_DLLCHARACTERISTICS_NX_COMPAT.",
                "severity": "medium",
                "url_or_component": str(binary_path),
                "cwe": "CWE-119",
                "confidence": 95.0,
                "scanner_source": "pe_static",
                "analysis_mode": "static_analysis",
            }
        )
    if not (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF):
        findings.append(
            {
                "title": "PE Binary Missing Control Flow Guard (CFG)",
                "description": f"{binary_path.name} does not enable IMAGE_DLLCHARACTERISTICS_GUARD_CF.",
                "severity": "low",
                "url_or_component": str(binary_path),
                "cwe": "CWE-693",
                "confidence": 95.0,
                "scanner_source": "pe_static",
                "analysis_mode": "static_analysis",
            }
        )

    # Security directory (index 4 in DataDirectory)
    sec_dir_offset = opt_offset + (144 if is_pe32_plus else 128)
    if sec_dir_offset + 8 <= len(data):
        cert_rva, cert_size = struct.unpack_from("<II", data, sec_dir_offset)
        if cert_rva == 0 or cert_size == 0:
            findings.append(
                {
                    "title": "PE Binary Missing Embedded Authenticode Signature",
                    "description": f"{binary_path.name} has no Authenticode certificate table in PE DataDirectory.",
                    "severity": "low",
                    "url_or_component": str(binary_path),
                    "cwe": "CWE-345",
                    "confidence": 90.0,
                    "scanner_source": "pe_static",
                    "analysis_mode": "static_analysis",
                }
            )
    return findings


def inspect_elf_headers(binary_path: Path) -> list[dict[str, Any]]:
    """Inspect ELF e_type to check Position Independent Executable (PIE / ET_DYN)."""
    data = binary_path.read_bytes()
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return []
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type == 2:  # ET_EXEC (non-PIE)
        return [
            {
                "title": "Linux ELF Binary Compiled Without PIE (ET_EXEC)",
                "description": f"{binary_path.name} is a fixed-address ELF executable (ET_EXEC), weakening ASLR.",
                "severity": "medium",
                "url_or_component": str(binary_path),
                "cwe": "CWE-119",
                "confidence": 95.0,
                "scanner_source": "elf_static",
                "analysis_mode": "static_analysis",
            }
        ]
    return []


def inspect_electron_or_configs(target_path: Path) -> list[dict[str, Any]]:
    """Inspect Electron JS configs and thick-client .config/.json/.ini files statically."""
    findings: list[dict[str, Any]] = []
    files = [target_path] if target_path.is_file() else list(target_path.rglob("*"))
    for f in files:
        if not f.is_file():
            continue
        if f.suffix.lower() in {".js", ".ts", ".json", ".config", ".xml", ".ini"} and f.stat().st_size < 2_000_000:
            text = f.read_text(encoding="utf-8", errors="replace")
            if "nodeIntegration" in text and re.search(r"nodeIntegration\s*:\s*true", text):
                findings.append(
                    {
                        "title": "Electron nodeIntegration Enabled",
                        "description": f"Renderer BrowserWindow enables nodeIntegration: true in {f.name}.",
                        "severity": "high",
                        "url_or_component": str(f),
                        "cwe": "CWE-94",
                        "confidence": 90.0,
                        "scanner_source": "electron_static",
                        "analysis_mode": "static_analysis",
                    }
                )
            if "contextIsolation" in text and re.search(r"contextIsolation\s*:\s*false", text):
                findings.append(
                    {
                        "title": "Electron contextIsolation Disabled",
                        "description": f"contextIsolation: false detected in {f.name}, increasing preload prototype-pollution risk.",
                        "severity": "high",
                        "url_or_component": str(f),
                        "cwe": "CWE-284",
                        "confidence": 90.0,
                        "scanner_source": "electron_static",
                        "analysis_mode": "static_analysis",
                    }
                )
            for label, pat in SECRET_CONFIG_PATTERNS:
                if pat.search(text):
                    findings.append(
                        {
                            "title": f"Thick Client {label}",
                            "description": f"Sensitive pattern matched in {f.name}.",
                            "severity": "medium",
                            "url_or_component": str(f),
                            "cwe": "CWE-798",
                            "confidence": 70.0,
                            "scanner_source": "config_static",
                            "analysis_mode": "static_analysis",
                        }
                    )
    return findings


def analyze_thick_client_static(target_path: Path) -> list[dict[str, Any]]:
    """Run safe static binary and configuration checks without executing unknown binaries."""
    findings: list[dict[str, Any]] = []
    if target_path.is_file():
        findings.extend(inspect_pe_headers(target_path))
        findings.extend(inspect_elf_headers(target_path))
        findings.extend(inspect_electron_or_configs(target_path))
    elif target_path.is_dir():
        for exe in target_path.rglob("*"):
            if exe.is_file() and exe.suffix.lower() in {".exe", ".dll"}:
                findings.extend(inspect_pe_headers(exe))
            elif exe.is_file() and exe.suffix == "":
                findings.extend(inspect_elf_headers(exe))
        findings.extend(inspect_electron_or_configs(target_path))
    return findings
