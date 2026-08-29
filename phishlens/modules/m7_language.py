"""
M7 - Language & social engineering.

Authentication (M1) and identity (M2) look at *where a mail comes from*. But a
lot of real spam/phishing is sent from throwaway domains that pass
authentication and whose From / Return-Path align - so M1 and M2 stay quiet.
What still gives these mails away is *what they say*: threats about your account,
false urgency, requests to verify credentials, and prize / reward bait.

M7 scans the Subject + body text (HTML stripped) for these social-engineering
patterns.

Design note - deliberately a SUPPORTING signal:
Language is easy for an attacker to vary, and ordinary mail sometimes sounds
urgent too, so each signal is worth only a few points and the module is capped
low (MAX = 14). On its own M7 should rarely decide a verdict; stacked with M1/M2
it tips a borderline mail into "Suspicious" for a human to review. It must not
fire on normal mail (the legitimate sample must still score 0).

Signals:
  M7.ACCOUNT_THREAT    - account suspended / blocked / limited / will be closed
  M7.CREDENTIAL_LURE   - "verify your account", "click here to confirm / log in"
  M7.URGENCY           - "within 24 hours", "immediately", "final notice"
  M7.REWARD_BAIT       - "you have won", "claim your prize / bonus", "free spins"
  M7.DATA_LOSS_THREAT  - "your photos and videos will be deleted"
  M7.GENERIC_GREETING  - "Dear Customer / User / Member"  (weak)

Limitation: the patterns are English-only. Non-English lures (e.g. French spam)
are left to other modules (M2 junk-domain, later M3/M5). This is documented, not
hidden.
"""
from __future__ import annotations
import re
from .base import DetectionModule
from ..models import ModuleResult
from ..parser import ParsedEmail

MAX = 14

# points per signal (kept small on purpose - language is weak, faked easily)
PTS_ACCOUNT_THREAT = 4
PTS_CREDENTIAL     = 4
PTS_URGENCY        = 3
PTS_REWARD         = 3
PTS_DATA_LOSS      = 3
PTS_GREETING       = 2   # weak, common in bulk mail too

# each entry: (rule_id, description, points, [regex patterns])
SIGNALS = [
    ("M7.ACCOUNT_THREAT",
     "Threatens the recipient's account (suspended / blocked / closed).",
     PTS_ACCOUNT_THREAT, [
        r"\baccount (?:has been |is |was |will be )?(?:suspend|block|limit|lock|"
        r"disabl|deactivat|clos|terminat|restrict|on hold)",
        r"\bwe(?:'ve| have)? (?:blocked|suspended|locked|disabled|limited) your",
        r"\byour account (?:will|may) be (?:closed|terminated|deleted|suspended)",
     ]),
    ("M7.CREDENTIAL_LURE",
     "Asks the recipient to verify / confirm credentials or click to log in.",
     PTS_CREDENTIAL, [
        r"\bverify (?:your )?(?:account|identity|email|payment|billing|information)",
        r"\bconfirm your (?:account|identity|password|details|payment|information)",
        r"\b(?:re-?activate|restore|re-?verify|re-?confirm) your account",
        r"\bclick (?:here|below|the link) to (?:verify|confirm|log ?in|update|restore|reactivate)",
        r"\bupdate your (?:payment|billing|account|password) (?:details|information)",
        r"\blog ?in to (?:verify|confirm|restore|secure|reactivate)",
     ]),
    ("M7.URGENCY",
     "Uses false urgency or a short deadline to pressure the recipient.",
     PTS_URGENCY, [
        r"\bwithin \d{1,2}\s*(?:hours|hrs|minutes|business days)\b",
        r"\b(?:24|48|72)\s*(?:hours|hrs)\b",
        r"\b(?:act|respond|verify|confirm|reply) (?:now|immediately|today|right away)",
        r"\b(?:final|last) (?:notice|warning|reminder|chance)\b",
        r"\bexpire(?:s|d)? (?:today|soon|in \d)",
        r"\bimmediate (?:action|attention) (?:is )?(?:required|needed)",
        r"\burgent(?:ly)?\b",
     ]),
    ("M7.REWARD_BAIT",
     "Dangles a prize, bonus, refund or winnings to bait a click.",
     PTS_REWARD, [
        r"\byou(?:'ve| have)? (?:won|been (?:selected|chosen|awarded))\b",
        r"\bcongratulations?\b.*\b(?:won|winner|selected|prize|bonus|reward)\b",
        r"\bclaim your (?:prize|reward|bonus|gift|voucher|cash|winnings|refund)",
        r"\bfree (?:spins?|bonus|gift|voucher|cash|reward)\b",
        r"\b(?:welcome|signup|sign-up) bonus\b",
        r"\byou (?:qualify|are eligible) for\b",
        r"\b(?:\$|usd|eur|£|€)\s?\d[\d,]*\b.*\b(?:won|claim|added|bonus|reward|prize)\b",
        r"\badded to your account\b",
     ]),
    ("M7.DATA_LOSS_THREAT",
     "Threatens that the recipient's data / media will be deleted or lost.",
     PTS_DATA_LOSS, [
        r"\b(?:photos?|videos?|files?|data|account|messages?) (?:and \w+ )?"
        r"will be (?:permanently )?(?:deleted|removed|lost|erased)",
        r"\bpermanently (?:deleted|removed|erased)\b",
     ]),
    ("M7.GENERIC_GREETING",
     "Impersonal greeting ('Dear Customer') instead of the recipient's name.",
     PTS_GREETING, [
        r"\bdear (?:customer|user|member|account holder|client|sir/madam|valued (?:customer|member))\b",
     ]),
]

_HTML_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


def _plain_text(email: ParsedEmail) -> str:
    """Subject + body as lowercase plain text (HTML stripped)."""
    body = email.body_text or ""
    if not body and email.body_html:
        body = _HTML_TAG.sub(" ", email.body_html)
    text = f"{email.subject or ''} \n {body}"
    text = _WS.sub(" ", text).lower()
    return text


class M7Language(DetectionModule):
    name = "M7 Language"
    max_points = MAX

    def analyze(self, email: ParsedEmail) -> ModuleResult:
        r = self._result()
        text = _plain_text(email)

        # Nothing to read (e.g. empty / attachment-only mail) -> can't judge.
        if len(text.strip()) < 3:
            r.evaluated = False
            return r

        for rule_id, desc, pts, patterns in SIGNALS:
            for pat in patterns:
                m = re.search(pat, text)
                if m:
                    snippet = m.group(0)
                    if len(snippet) > 60:
                        snippet = snippet[:57] + "..."
                    r.add(rule_id, desc, points=pts,
                          evidence=f"matched: \"{snippet.strip()}\"",
                          attack_id="T1566")
                    break   # count each signal at most once

        if r.points > MAX:
            r.points = MAX
        return r
