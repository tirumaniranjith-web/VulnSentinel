"""Built-in iOS static analysis for Info.plist, IPA archives, and extracted sources."""

import plistlib
import re
import zipfile
from pathlib import Path
from typing import Any

IOS_CODE_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "Deprecated UIWebView Usage Detected",
        "medium",
        "CWE-749",
        re.compile(r"\bUIWebView\b"),
    ),
    (
        "Weak Cryptographic Hash (CC_MD5 / SHA1)",
        "medium",
        "CWE-327",
        re.compile(r"\b(CC_MD5|CC_SHA1|kCCOptionECBMode)\b"),
    ),
    (
        "Insecure Keychain Accessibility (kSecAttrAccessibleAlways)",
        "high",
        "CWE-311",
        re.compile(r"kSecAttrAccessibleAlways(?:ThisDeviceOnly)?"),
    ),
    (
        "Potential Sensitive Logging via NSLog",
        "low",
        "CWE-532",
        re.compile(r"NSLog\s*\(.*(?:token|password|secret|auth)", re.IGNORECASE),
    ),
)


def analyze_ios_info_plist(plist_bytes: bytes, source_name: str = "Info.plist") -> list[dict[str, Any]]:
    """Inspect iOS Info.plist for ATS bypasses and custom URL schemes."""
    findings: list[dict[str, Any]] = []
    data = plistlib.loads(plist_bytes)

    ats = data.get("NSAppTransportSecurity")
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        findings.append(
            {
                "title": "iOS App Transport Security (ATS) Globally Disabled",
                "description": "NSAllowsArbitraryLoads is set to true in Info.plist, permitting unencrypted HTTP traffic.",
                "severity": "high",
                "url_or_component": source_name,
                "cwe": "CWE-319",
                "confidence": 95.0,
                "scanner_source": "ios_static",
                "analysis_mode": "static_analysis",
            }
        )

    url_types = data.get("CFBundleURLTypes")
    if isinstance(url_types, list) and url_types:
        schemes = [s for item in url_types if isinstance(item, dict) for s in item.get("CFBundleURLSchemes", [])]
        if schemes:
            findings.append(
                {
                    "title": "Custom iOS URL Schemes Registered",
                    "description": f"App registers custom URL schemes ({', '.join(schemes)}); verify input validation and prefer Universal Links.",
                    "severity": "informational",
                    "url_or_component": source_name,
                    "cwe": "CWE-939",
                    "confidence": 90.0,
                    "scanner_source": "ios_static",
                    "analysis_mode": "static_analysis",
                }
            )
    return findings


def analyze_ios_artifact(artifact_path: Path) -> list[dict[str, Any]]:
    """Analyze an IPA archive or extracted iOS bundle/source directory statically."""
    findings: list[dict[str, Any]] = []
    if artifact_path.is_file() and zipfile.is_zipfile(artifact_path):
        with zipfile.ZipFile(artifact_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith("Info.plist"):
                    findings.extend(analyze_ios_info_plist(zf.read(name), name))
        return findings

    if artifact_path.is_dir():
        for plist_file in artifact_path.rglob("Info.plist"):
            findings.extend(analyze_ios_info_plist(plist_file.read_bytes(), str(plist_file)))
        for src_file in artifact_path.rglob("*"):
            if src_file.is_file() and src_file.suffix in {".swift", ".m", ".mm", ".h"}:
                content = src_file.read_text(encoding="utf-8", errors="replace")
                for title, sev, cwe, pattern in IOS_CODE_PATTERNS:
                    if pattern.search(content):
                        findings.append(
                            {
                                "title": title,
                                "description": f"Pattern matched in {src_file.name}.",
                                "severity": sev,
                                "url_or_component": str(src_file),
                                "cwe": cwe,
                                "confidence": 70.0,
                                "scanner_source": "ios_static",
                                "analysis_mode": "static_analysis",
                            }
                        )
    return findings
