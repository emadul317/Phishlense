"""
PhishLens core data models.

These define the *contract* every detection module must follow. Because every
module returns the same ModuleResult shape, modules can be developed and tested
independently and the scoring engine can treat them uniformly.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List


@dataclass
class Finding:
    """A single reason that contributed to the risk score."""
    rule_id: str            # e.g. "M1.DMARC_FAIL"
    description: str        # human-readable explanation
    points: int             # how many points this finding added
    evidence: str = ""      # excerpt from the email that triggered it
    attack_id: str = ""     # MITRE ATT&CK technique id, e.g. "T1566"


@dataclass
class IOC:
    """An indicator of compromise extracted from the email."""
    type: str               # "ip" | "domain" | "url" | "hash" | "email"
    value: str

    def __hash__(self):
        return hash((self.type, self.value))

    def __eq__(self, other):
        return isinstance(other, IOC) and (self.type, self.value) == (other.type, other.value)


@dataclass
class ModuleResult:
    """
    The single shape every module returns.

    points / max_points let the scoring engine sum contributions and also know
    how much evidence a module *could* have produced (used for confidence).
    evaluated=False means the module had nothing to judge (e.g. no attachment),
    which lowers confidence rather than the score.
    """
    module: str
    points: int = 0
    max_points: int = 0
    evaluated: bool = True
    findings: List[Finding] = field(default_factory=list)
    iocs: List[IOC] = field(default_factory=list)

    def add(self, rule_id: str, description: str, points: int,
            evidence: str = "", attack_id: str = ""):
        self.findings.append(Finding(rule_id, description, points, evidence, attack_id))
        self.points += points

    def add_ioc(self, ioc_type: str, value: str):
        if value:
            self.iocs.append(IOC(ioc_type, value))
