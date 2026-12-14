"""API Security Engine implementation (Prompt 3)."""

from api_scanner.contracts import ApiScanConfig, ApiScannerEngine
from scanner_adapters.api_tools import InqlAdapter, OffatAdapter, RestlerAdapter, SchemathesisAdapter
from scanner_adapters.base import ScannerAdapter
from scanner_adapters.web_tools import NucleiAdapter, ZapAdapter


class DefaultApiScannerEngine(ApiScannerEngine):
    """Orchestrates API schema fuzzing, GraphQL introspection, and BOLA/BFLA checks."""

    ADAPTERS: dict[str, type[ScannerAdapter]] = {
        "schemathesis": SchemathesisAdapter,
        "offat": OffatAdapter,
        "restler": RestlerAdapter,
        "inql": InqlAdapter,
        "zap": ZapAdapter,
        "nuclei": NucleiAdapter,
    }

    def supported_tools(self) -> list[str]:
        return sorted(self.ADAPTERS.keys())

    def build_execution_plan(self, config: ApiScanConfig) -> list[str]:
        if config.selected_scanners:
            return [s for s in config.selected_scanners if s in self.ADAPTERS]
        if config.spec_format == "graphql":
            return ["inql", "nuclei"]
        if config.profile == "deep":
            return ["schemathesis", "offat", "restler", "zap", "nuclei"]
        return ["schemathesis", "offat", "nuclei"]

    def get_adapter(self, name: str) -> ScannerAdapter:
        return self.ADAPTERS[name]()
