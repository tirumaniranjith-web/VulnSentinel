"""Unit tests for ScannerRegistry real availability probing."""

from scanner_adapters.base import ScannerMetadata
from scanner_adapters.registry import ScannerRegistry


def test_scanner_registry_reports_missing_binary_without_faking() -> None:
    fake_missing = ScannerMetadata(
        name="nonexistent_scanner_xyz",
        display_name="Nonexistent Scanner",
        category="web",
        execution_mode="subprocess",
        binary_or_image="definitely_not_installed_binary_xyz_999",
    )
    registry = ScannerRegistry(tools=(fake_missing,))
    results = registry.probe_all()
    assert len(results) == 1
    assert results[0].available is False
    assert results[0].status == "missing"
