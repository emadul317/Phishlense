"""
PhishLens email parser.

Turns a raw .eml (RFC 5322 + MIME) into a structured ParsedEmail object that
the detection modules consume. It never executes anything in the email; it only
reads headers, text, and attachment metadata.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, getaddresses
from typing import List, Dict, Optional
import re


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    raw: bytes
    headers: Dict[str, str]          # lowercased name -> first value
    all_received: List[str]          # every Received: header, top-to-bottom
    from_name: str
    from_addr: str
    return_path: str
    reply_to: str
    to: str
    subject: str
    date: str
    message_id: str
    auth_results: str                # Authentication-Results header (raw)
    received_spf: str                # Received-SPF header (raw)
    body_text: str
    body_html: str
    attachments: List[Attachment] = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def from_domain(self) -> str:
        return _domain_of(self.from_addr)

    @property
    def return_path_domain(self) -> str:
        return _domain_of(self.return_path)

    @property
    def reply_to_domain(self) -> str:
        return _domain_of(self.reply_to)


def _domain_of(addr: str) -> str:
    if not addr:
        return ""
    addr = parseaddr(addr)[1] or addr
    if "@" in addr:
        return addr.rsplit("@", 1)[-1].strip().lower().strip(">").strip()
    return ""


def _clean(s: Optional[str]) -> str:
    return (s or "").replace("\r", " ").replace("\n", " ").strip()


def parse_email(source) -> ParsedEmail:
    """source: a filesystem path (str) or raw bytes."""
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        with open(source, "rb") as f:
            raw = f.read()

    msg = BytesParser(policy=policy.default).parsebytes(raw)

    # first value per header (lowercased keys)
    headers: Dict[str, str] = {}
    for k, v in msg.items():
        lk = k.lower()
        if lk not in headers:
            headers[lk] = _clean(v)

    all_received = [_clean(v) for (k, v) in msg.items() if k.lower() == "received"]

    from_name, from_addr = parseaddr(headers.get("from", ""))
    reply_to = parseaddr(headers.get("reply-to", ""))[1]
    return_path = parseaddr(headers.get("return-path", ""))[1]

    # bodies
    body_text, body_html = _extract_bodies(msg)
    attachments = _extract_attachments(msg)

    return ParsedEmail(
        raw=raw,
        headers=headers,
        all_received=all_received,
        from_name=_clean(from_name),
        from_addr=from_addr.lower(),
        return_path=return_path.lower(),
        reply_to=reply_to.lower(),
        to=headers.get("to", ""),
        subject=headers.get("subject", ""),
        date=headers.get("date", ""),
        message_id=headers.get("message-id", ""),
        auth_results=headers.get("authentication-results", ""),
        received_spf=headers.get("received-spf", ""),
        body_text=body_text,
        body_html=body_html,
        attachments=attachments,
    )


def _extract_bodies(msg):
    text, html = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition") or "")
            if "attachment" in disp.lower():
                continue
            try:
                payload = part.get_content()
            except Exception:
                continue
            if ctype == "text/plain" and isinstance(payload, str):
                text += payload
            elif ctype == "text/html" and isinstance(payload, str):
                html += payload
    else:
        try:
            payload = msg.get_content()
            if msg.get_content_type() == "text/html":
                html = payload if isinstance(payload, str) else ""
            else:
                text = payload if isinstance(payload, str) else ""
        except Exception:
            pass
    return text, html


def _extract_attachments(msg) -> List[Attachment]:
    import hashlib
    out: List[Attachment] = []
    if not msg.is_multipart():
        return out
    for part in msg.walk():
        disp = str(part.get("Content-Disposition") or "")
        filename = part.get_filename()
        if "attachment" in disp.lower() or filename:
            try:
                data = part.get_payload(decode=True) or b""
            except Exception:
                data = b""
            out.append(Attachment(
                filename=_clean(filename) or "(unnamed)",
                content_type=part.get_content_type(),
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest() if data else "",
            ))
    return out
