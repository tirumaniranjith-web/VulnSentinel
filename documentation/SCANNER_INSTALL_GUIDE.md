# VulnSentinel Scanner Installation Guide

Verify installed tools at any time via:
```powershell
vulnsentinel tools check
```

## Priority Scanners
1. **OWASP ZAP (Docker):** `docker pull ghcr.io/zaproxy/zaproxy:stable`
2. **Nuclei:** Install ProjectDiscovery `nuclei` binary onto PATH (`winget` / Go / release binary).
3. **Semgrep:** `pip install semgrep` (Linux/WSL2 or Docker).
4. **Dalfox:** Install `dalfox` Go binary onto PATH.
5. **Arjun:** `pip install arjun`
6. **Schemathesis:** `pip install schemathesis`
7. **RESTler:** `docker pull mcr.microsoft.com/restlerfuzzer/restler:latest`
8. **MobSF:** `docker pull opensecurity/mobile-security-framework-mobsf:latest` (configure `MOBSF_API_URL` & `MOBSF_API_KEY` in `.env`).
9. **Frida & Objection:** `pip install frida-tools objection` (requires authorized device/emulator).
10. **Ghidra:** Install JDK 17+ and Ghidra; add `support/analyzeHeadless` to PATH.
11. **capa & FLOSS:** Download Mandiant FLARE `capa` and `floss` binaries onto PATH.
12. **Additional Tools:** `nmap`, `katana`, `ffuf`, `wapiti`, `gitleaks`, `trivy`, `offat`, `jadx`, `apkleaks`, `winchecksec`, `yara`, and `drwetter/testssl.sh:latest`.

> **Note:** Built-in static analyzers for Android (`AndroidManifest.xml`), iOS (`Info.plist`), Thick Client (PE/ELF headers, Electron configs), JWT cryptographic validation, and BOLA/BFLA HTTP comparison work natively without external binaries.
