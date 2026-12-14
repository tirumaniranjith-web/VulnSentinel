"""Built-in Android static analysis for AndroidManifest.xml and extracted APK/source artifacts."""

import re
import zipfile
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}

CODE_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "Insecure WebView JavaScript Bridge",
        "high",
        "CWE-749",
        re.compile(r"addJavascriptInterface\s*\(", re.IGNORECASE),
    ),
    (
        "World-Readable / Writeable SharedPreferences Mode",
        "medium",
        "CWE-276",
        re.compile(r"MODE_WORLD_(READABLE|WRITEABLE)"),
    ),
    (
        "Weak Cryptographic Algorithm (ECB / MD5)",
        "medium",
        "CWE-327",
        re.compile(r"(AES/ECB|MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"'])"),
    ),
    (
        "Potential Hardcoded Secret / API Key",
        "high",
        "CWE-798",
        re.compile(r"""(?:api_key|secret_key|aws_secret|password)\s*[:=]\s*["'][A-Za-z0-9_\-]{12,}["']""", re.IGNORECASE),
    ),
)


def analyze_android_manifest_xml(xml_text: str, source_name: str = "AndroidManifest.xml") -> list[dict[str, Any]]:
    """Inspect decoded AndroidManifest.xml for security misconfigurations."""
    findings: list[dict[str, Any]] = []
    root = ET.fromstring(xml_text)
    app = root.find("application")

    if app is not None:
        if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            findings.append(
                {
                    "title": "Android Application Debuggable Enabled",
                    "description": "android:debuggable=\"true\" permits runtime debugger attachment and memory inspection.",
                    "severity": "high",
                    "url_or_component": source_name,
                    "cwe": "CWE-489",
                    "owasp_category": "M10:2024-Insufficient Cryptography/Config",
                    "confidence": 95.0,
                    "scanner_source": "android_static",
                    "analysis_mode": "static_analysis",
                }
            )
        if app.attrib.get(f"{ANDROID_NS}allowBackup", "true") == "true":
            findings.append(
                {
                    "title": "Android Application Backup Allowed",
                    "description": "android:allowBackup is enabled, allowing ADB backup extraction of local app data.",
                    "severity": "medium",
                    "url_or_component": source_name,
                    "cwe": "CWE-921",
                    "confidence": 85.0,
                    "scanner_source": "android_static",
                    "analysis_mode": "static_analysis",
                }
            )
        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            findings.append(
                {
                    "title": "Cleartext Network Traffic Permitted",
                    "description": "android:usesCleartextTraffic=\"true\" disables platform cleartext HTTP protections.",
                    "severity": "medium",
                    "url_or_component": source_name,
                    "cwe": "CWE-319",
                    "confidence": 90.0,
                    "scanner_source": "android_static",
                    "analysis_mode": "static_analysis",
                }
            )

        for tag in ("activity", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                comp_name = comp.attrib.get(f"{ANDROID_NS}name", tag)
                exported = comp.attrib.get(f"{ANDROID_NS}exported")
                perm = comp.attrib.get(f"{ANDROID_NS}permission")
                has_intent = comp.find("intent-filter") is not None
                if (exported == "true" or (exported is None and has_intent)) and not perm:
                    findings.append(
                        {
                            "title": f"Exported Android {tag.title()} Without Permission Guard: {comp_name}",
                            "description": f"Component '{comp_name}' is exported without an enforcing android:permission.",
                            "severity": "medium",
                            "url_or_component": f"{source_name}::{comp_name}",
                            "cwe": "CWE-926",
                            "confidence": 85.0,
                            "scanner_source": "android_static",
                            "analysis_mode": "static_analysis",
                        }
                    )

    for perm_el in root.findall("uses-permission"):
        perm_name = perm_el.attrib.get(f"{ANDROID_NS}name", "")
        if perm_name in DANGEROUS_PERMISSIONS:
            findings.append(
                {
                    "title": f"Dangerous Android Permission Requested: {perm_name}",
                    "description": f"Manifest requests sensitive permission {perm_name}; verify least-privilege necessity.",
                    "severity": "informational",
                    "url_or_component": source_name,
                    "cwe": "CWE-250",
                    "confidence": 95.0,
                    "scanner_source": "android_static",
                    "analysis_mode": "static_analysis",
                }
            )

    return findings


def analyze_android_artifact(artifact_path: Path) -> list[dict[str, Any]]:
    """Run static analysis across an APK/AAB archive or extracted directory/source."""
    findings: list[dict[str, Any]] = []
    if artifact_path.is_file() and zipfile.is_zipfile(artifact_path):
        with zipfile.ZipFile(artifact_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" in names:
                raw = zf.read("AndroidManifest.xml")
                if raw.lstrip().startswith(b"<"):
                    findings.extend(analyze_android_manifest_xml(raw.decode("utf-8", errors="replace")))
        return findings

    if artifact_path.is_dir():
        manifest = artifact_path / "AndroidManifest.xml"
        if manifest.is_file():
            text = manifest.read_text(encoding="utf-8", errors="replace")
            if text.lstrip().startswith("<"):
                findings.extend(analyze_android_manifest_xml(text, str(manifest)))

        for src_file in artifact_path.rglob("*"):
            if src_file.is_file() and src_file.suffix in {".java", ".kt", ".xml", ".js", ".json"}:
                content = src_file.read_text(encoding="utf-8", errors="replace")
                for title, sev, cwe, pattern in CODE_PATTERNS:
                    if pattern.search(content):
                        findings.append(
                            {
                                "title": title,
                                "description": f"Pattern matched in {src_file.name}.",
                                "severity": sev,
                                "url_or_component": str(src_file),
                                "cwe": cwe,
                                "confidence": 70.0,
                                "scanner_source": "android_static",
                                "analysis_mode": "static_analysis",
                            }
                        )
    return findings
