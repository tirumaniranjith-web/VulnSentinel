"""Thick Client Security Engine orchestrating safe static & isolated runtime tools."""

from pathlib import Path
from typing import Any

from scanner_adapters.base import ScannerAdapter
from scanner_adapters.thickclient_tools import (
    CapaAdapter,
    FlossAdapter,
    GhidraAdapter,
    ProcmonAdapter,
    WinchecksecAdapter,
    YaraAdapter,
)
from thickclient_scanner.binary_analyzer import analyze_thick_client_static
from thickclient_scanner.contracts import ThickClientScannerEngine


class DefaultThickClientEngine(ThickClientScannerEngine):
    """Coordinates static PE/ELF/Electron/.NET analysis and isolated binary inspection."""

    ADAPTERS: dict[str, type[ScannerAdapter]] = {
        "winchecksec": WinchecksecAdapter,
        "yara": YaraAdapter,
        "capa": CapaAdapter,
        "floss": FlossAdapter,
        "ghidra": GhidraAdapter,
        "procmon": ProcmonAdapter,
    }

    def supported_tools(self) -> list[str]:
        return ["pe_elf_static", *sorted(self.ADAPTERS.keys())]

    @staticmethod
    def run_builtin_static(target_path: Path) -> list[dict[str, Any]]:
        return analyze_thick_client_static(target_path)
