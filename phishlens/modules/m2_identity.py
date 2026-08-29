"""
M2 - Identity alignment.

M1 only reads SPF/DKIM/DMARC. But modern spam usually *passes* those checks:
the attacker owns a throwaway domain and sets up authentication for it, so the
mail genuinely comes from the domain it claims - it is just a junk domain.
Authentication proves ORIGIN, not TRUSTWORTHINESS.

M2 looks at *who the mail claims to be* and whether that story is consistent:

  M2.FROM_RETURNPATH_MISMATCH  - visible From domain != envelope Return-Path domain
  M2.REPLYTO_MISMATCH          - replies would go to a different domain than From
  M2.BRAND_IN_SUBDOMAIN        - a known brand hidden as a sub-domain label
                                 (e.g. google.com.sex-kontakte.at)
  M2.IMPERSONATES_RECIPIENT    - From display-name is the recipient's own name,
                                 but sent from an unrelated domain
  M2.JUNK_SENDER_DOMAIN        - random / repeated-label sender domain
                                 (e.g. tq55id.tq55id.tq55id.us)

Domains are compared on their REGISTERED domain (eTLD+1) so that legitimate
bulk senders align - accounts.google.com and bounce.classroom.google.com both
reduce to google.com. Uses tldextract if installed, otherwise a built-in list
of common multi-part suffixes (works with the standard library alone).
"""
from __future__ import annotations
import re
from email.utils import parseaddr
from .base import DetectionModule
from ..models import ModuleResult
from ..parser import ParsedEmail

MAX = 30

# points per signal
PTS_RETURNPATH  = 10   # envelope misalignment - one of the strongest header signals
PTS_REPLYTO     = 8
PTS_BRAND_SUB   = 9
PTS_IMPERSONATE = 9    # From display-name is the recipient's own name
PTS_JUNK_DOMAIN = 6

# well-known brands attackers like to impersonate
BRANDS = {
    "google", "gmail", "paypal", "apple", "icloud", "microsoft", "outlook",
    "office365", "amazon", "facebook", "instagram", "whatsapp", "netflix",
    "linkedin", "dhl", "fedex", "ups", "chase", "wellsfargo", "bank",
    "coinbase", "binance", "steam", "dropbox", "adobe",
}

# common multi-part public suffixes (fallback when tldextract is absent)
MULTI_SUFFIX = {
    "com.br", "com.ar", "com.mx", "com.au", "com.co", "com.tr", "com.cn",
    "com.hk", "com.sg", "com.my", "com.ph", "com.vn", "com.pk", "com.ua",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "co.kr", "co.in",
    "co.za", "co.nz", "co.th", "co.id", "or.id", "my.id", "web.id",
    "com.bd", "ac.bd", "edu.bd", "gov.bd", "net.bd", "com.de",
}

try:                                   # nicer results if the package is present
    import tldextract                  # noqa
    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # offline, cached
except Exception:                      # stdlib-only fallback
    _EXTRACT = None


def _reg_domain(addr_or_host: str) -> str:
    """Reduce an address or hostname to its registered domain (eTLD+1)."""
    if not addr_or_host:
        return ""
    host = parseaddr(addr_or_host)[1] or addr_or_host
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    host = host.strip().lower().strip(".").strip(">").strip()
    if not host or "." not in host:
        return host

    if _EXTRACT is not None:
        ext = _EXTRACT(host)
        return f"{ext.domain}.{ext.suffix}" if ext.suffix and ext.domain else host

    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _host_of(addr_or_host: str) -> str:
    if not addr_or_host:
        return ""
    host = parseaddr(addr_or_host)[1] or addr_or_host
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    return host.strip().lower().strip(".").strip(">").strip()


def _alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _looks_junk(host: str) -> bool:
    """Random-looking or repeated-label sender host."""
    if not host:
        return False
    labels = host.split(".")
    # a label repeated (e.g. tq55id.tq55id.tq55id)
    for lab in labels:
        if len(lab) >= 3 and labels.count(lab) >= 2:
            return True
    # a long run of the same character (e.g. ouuuuuuuuuu)
    if re.search(r"(.)\1{5,}", host):
        return True
    return False


def _brand_in_subdomain(host: str, reg: str):
    """A brand name sits in the host but is NOT the registered domain's main
    label -> the brand is being used to look trustworthy."""
    if not host or not reg:
        return None
    main_label = reg.split(".")[0]        # e.g. 'google' from google.com
    labels = set(host.split("."))
    for brand in BRANDS:
        if brand in labels and main_label != brand:
            return brand
    return None


class M2Identity(DetectionModule):
    name = "M2 Identity"
    max_points = MAX

    def analyze(self, email: ParsedEmail) -> ModuleResult:
        r = self._result()

        from_reg   = _reg_domain(email.from_addr)
        rp_reg     = _reg_domain(email.return_path)
        reply_reg  = _reg_domain(email.reply_to)

        # If there is no From address at all, we cannot judge identity.
        if not from_reg:
            r.evaluated = False
            r.add("M2.NO_FROM",
                  "No From address to evaluate sender identity.",
                  points=0, evidence="(From header missing/empty)",
                  attack_id="T1566")
            return r

        # 1) From vs Return-Path (envelope) alignment
        if rp_reg and rp_reg != from_reg:
            r.add("M2.FROM_RETURNPATH_MISMATCH",
                  "Visible sender domain does not match the envelope Return-Path domain.",
                  points=PTS_RETURNPATH,
                  evidence=f"From={from_reg} vs Return-Path={rp_reg}",
                  attack_id="T1566")
            r.add_ioc("domain", rp_reg)

        # 2) Reply-To alignment (where a reply would actually go)
        if reply_reg and reply_reg != from_reg:
            r.add("M2.REPLYTO_MISMATCH",
                  "Replies would go to a different domain than the sender.",
                  points=PTS_REPLYTO,
                  evidence=f"From={from_reg} vs Reply-To={reply_reg}",
                  attack_id="T1566")
            r.add_ioc("domain", reply_reg)

        # 3) Brand hidden in a sub-domain (checks From, Return-Path, Reply-To)
        for label, addr in (("From", email.from_addr),
                            ("Return-Path", email.return_path),
                            ("Reply-To", email.reply_to)):
            host = _host_of(addr)
            reg = _reg_domain(addr)
            brand = _brand_in_subdomain(host, reg)
            if brand:
                r.add("M2.BRAND_IN_SUBDOMAIN",
                      f"Brand '{brand}' used as a sub-domain to look legitimate; "
                      f"real domain is '{reg}'.",
                      points=PTS_BRAND_SUB,
                      evidence=f"{label} host={host}",
                      attack_id="T1566")
                break   # one is enough

        # 4) Impersonating the recipient (From name == recipient's own name)
        recipient_local = _alnum((parseaddr(email.to)[1] or "").split("@")[0])
        display = _alnum(email.from_name)
        if len(display) >= 4 and recipient_local and \
           (display in recipient_local or recipient_local in display):
            recipient_reg = _reg_domain(email.to)
            if recipient_reg and from_reg != recipient_reg:
                r.add("M2.IMPERSONATES_RECIPIENT",
                      "Sender display-name is the recipient's own name, but the "
                      "mail comes from an unrelated domain.",
                      points=PTS_IMPERSONATE,
                      evidence=f"name='{email.from_name}' from={from_reg}",
                      attack_id="T1566")

        # 5) Junk / randomised sender domain
        if _looks_junk(_host_of(email.from_addr)):
            r.add("M2.JUNK_SENDER_DOMAIN",
                  "Sender domain looks random or auto-generated (repeated labels "
                  "or long character runs).",
                  points=PTS_JUNK_DOMAIN,
                  evidence=f"from host={_host_of(email.from_addr)}",
                  attack_id="T1566")

        # record the sender domain as an IOC when anything fired
        if r.findings:
            r.add_ioc("domain", from_reg)

        if r.points > MAX:
            r.points = MAX
        return r
