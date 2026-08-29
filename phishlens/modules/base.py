"""Base class every detection module inherits. Enforces the contract."""
from __future__ import annotations
from ..models import ModuleResult
from ..parser import ParsedEmail


class DetectionModule:
    name: str = "base"
    max_points: int = 0

    def analyze(self, email: ParsedEmail) -> ModuleResult:  # pragma: no cover
        raise NotImplementedError

    def _result(self) -> ModuleResult:
        return ModuleResult(module=self.name, max_points=self.max_points)
