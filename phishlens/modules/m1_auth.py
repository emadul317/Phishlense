"""
M1 - Authentication.

Reads the sender-authentication results (SPF, DKIM, DMARC) recorded by the
receiving server in the Authentication-Results / Received-SPF headers, and
scores failures or absences. These are the hardest signals for an attacker to
forge, so this module carries the most weight (25 points).

IMPORTANT (evaluation note): we read the results *as recorded at receipt*. We do
NOT re-check SPF/DKIM/DMARC live, because for archived samples the DNS records
have changed and a live check would be meaningless.
"""
from __future__ import annotations
import re
from .base import DetectionModule
from ..models import ModuleResult
from ..parser import ParsedEmail

MAX = 25

# points for each observed state
SPF_POINTS   = {"fail": 8, "softfail": 5, "none": 3, "neutral": 2, "temperror": 1, "permerror": 2}
DKIM_POINTS  = {"fail": 8, "none": 5, "neutral": 2, "temperror": 1, "permerror": 2}
DMARC_POINTS = {"fail": 9, "none": 5, "quarantine": 6, "reject": 9}


def _find_result(mechanism: str, blob: str) -> str:
    """Extract e.g. spf=pass from an Authentication-Results blob."""
    if not blob:
        return ""
    m = re.search(rf"\b{mechanism}\s*=\s*([a-zA-Z]+)", blob, re.IGNORECASE)
    return m.group(1).lower() if m else ""


class M1Authentication(DetectionModule):
    name = "M1 Authentication"
    max_points = MAX

    def analyze(self, email: ParsedEmail) -> ModuleResult:
        r = self._result()
        blob = email.auth_results or ""

        spf = _find_result("spf", blob) or _spf_from_received(email.received_spf)
        dkim = _find_result("dkim", blob)
        dmarc = _find_result("dmarc", blob)

        # If we have no authentication information at all, we can't judge.
        if not any([spf, dkim, dmarc]):
            r.evaluated = False
            r.add("M1.NO_AUTH_DATA",
                  "No authentication results present in headers; cannot verify sender.",
                  points=3,
                  evidence="(Authentication-Results / Received-SPF header absent)",
                  attack_id="T1566")
            return r

        # SPF
        if spf and spf != "pass":
            pts = SPF_POINTS.get(spf, 3)
            r.add("M1.SPF_" + spf.upper(),
                  f"SPF result is '{spf}' (sender IP not authorised for the domain).",
                  points=pts, evidence=f"spf={spf}", attack_id="T1566")

        # DKIM
        if dkim and dkim != "pass":
            pts = DKIM_POINTS.get(dkim, 5)
            r.add("M1.DKIM_" + dkim.upper(),
                  f"DKIM result is '{dkim}' (message not validly signed by the domain).",
                  points=pts, evidence=f"dkim={dkim}", attack_id="T1566")

        # DMARC
        if dmarc and dmarc != "pass":
            pts = DMARC_POINTS.get(dmarc, 9)
            r.add("M1.DMARC_" + dmarc.upper(),
                  f"DMARC result is '{dmarc}' (fails domain alignment policy).",
                  points=pts, evidence=f"dmarc={dmarc}", attack_id="T1566")

        # cap at module max
        if r.points > MAX:
            r.points = MAX
        return r


def _spf_from_received(received_spf: str) -> str:
    """Received-SPF usually starts with the result word, e.g. 'softfail (...)'."""
    if not received_spf:
        return ""
    m = re.match(r"\s*([a-zA-Z]+)", received_spf)
    return m.group(1).lower() if m else ""
