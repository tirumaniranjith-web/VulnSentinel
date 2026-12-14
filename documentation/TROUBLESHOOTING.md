# VulnSentinel Troubleshooting & Known Limitations

## Common Issues
1. **`python` opens Microsoft Store or fails on Windows:**
   - Install Python 3.11+ from python.org or `winget install Python.Python.3.12` and reopen your terminal.
2. **Docker daemon unreachable (`//./pipe/docker_engine` not found):**
   - Start **Docker Desktop** and wait until the engine reports healthy before running `docker-compose -f deployment\docker-compose.yml up --build -d`.
3. **Assessment returns `403 scope_violation`:**
   - Ensure the project has at least one `include` ScopeRule matching the target, and that private/loopback targets are only tested if `ALLOW_PRIVATE_NETWORK_TARGETS=true` is explicitly enabled in `.env`.
4. **Scanner job shows `Tool unavailable (missing)`:**
   - VulnSentinel never fakes scanner results. Install the missing binary or pull the Docker image, then click **Probe & Sync Scanner Inventory** or run `vulnsentinel tools check`.

## Known Limitations (Current Release)
- Binary Android `AndroidManifest.xml` (AXML) requires JADX or MobSF to decode; plain XML manifests and extracted APK/source folders are analyzed directly by the built-in Python analyzer.
- Unknown Thick Client executables are analyzed statically by default; dynamic runtime monitoring (`Procmon.exe`) requires explicit sandboxing (`allow_isolated_runtime=True`) on an isolated analysis host/VM.
- Licensed Burp Suite integration requires external `BURP_API_URL` and `BURP_API_KEY` credentials.
