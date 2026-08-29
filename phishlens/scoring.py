"""
PhishLens scoring engine.

Runs all registered detection modules, sums their points into a 0-100 risk
score, maps the score to a verdict band, and computes a confidence level based
on how many modules actually had something to evaluate.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List
from .models import ModuleResult, Finding, IOC
from .parser import ParsedEmail


# ---- verdict bands (score -> verdict, recommended IR action) ----
VERDICT_BANDS = [
    (0, 24,  "Likely Legitimate",  "No action; return to user with confirmation."),
    (25, 49, "Suspicious",         "Analyst review; advise user not to interact pending confirmation."),
    (50, 74, "Likely Phishing",    "Warn user, block extracted IOCs, search for other recipients."),
    (75, 100, "Confirmed Phishing","Block immediately, purge from mailboxes, open an incident ticket."),
]


@dataclass
class Report:
    score: int
    verdict: str
    action: str
    confidence: str
    module_results: List[ModuleResult] = field(default_factory=list)

    @property
    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for m in self.module_results:
            out.extend(m.findings)
        return out

    @property
    def iocs(self) -> List[IOC]:
        seen, out = set(), []
        for m in self.module_results:
            for ioc in m.iocs:
                if ioc not in seen:
                    seen.add(ioc)
                    out.append(ioc)
        return out


def verdict_for(score: int):
    for lo, hi, verdict, action in VERDICT_BANDS:
        if lo <= score <= hi:
            return verdict, action
    return "Unknown", ""


def _confidence(results: List[ModuleResult]) -> str:
    total = len(results)
    if total == 0:
        return "low"
    evaluated = sum(1 for r in results if r.evaluated)
    ratio = evaluated / total
    if ratio >= 0.75:
        return "high"
    if ratio >= 0.4:
        return "medium"
    return "low"


def analyze(email: ParsedEmail, modules) -> Report:
    results = [m.analyze(email) for m in modules]
    score = min(sum(r.points for r in results), 100)
    verdict, action = verdict_for(score)
    return Report(
        score=score,
        verdict=verdict,
        action=action,
        confidence=_confidence(results),
        module_results=results,
    )
