"""RFC 5322 / MIME `.eml` parser extracting headers, bodies, anchors, and attachments."""

from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from bs4 import BeautifulSoup

from phishing_email_analyzer.models import ParsedEmail

_PLAIN_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.split("@", 1)[1].strip().rstrip(">").lower()


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw `.eml` MIME bytes into a structured ParsedEmail object."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    _rt_disp, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    _rp_disp, return_addr = parseaddr(str(msg.get("Return-Path", "")))

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            fname = part.get_filename()
            if fname or disp == "attachment":
                if fname:
                    attachments.append(fname)
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                continue
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                text_parts.append(str(content))
            elif ctype == "text/html":
                html_parts.append(str(content))
    else:
        ctype = msg.get_content_type()
        content = msg.get_content()
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(str(content))
        else:
            text_parts.append(str(content))

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)

    anchors: list[tuple[str, str]] = []
    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = str(tag["href"]).strip()
            disp_text = tag.get_text(" ", strip=True)
            anchors.append((href, disp_text))

    plain_urls = _PLAIN_URL_RE.findall(text_body)

    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_display=from_display.strip(),
        from_address=from_addr.strip().lower(),
        from_domain=_extract_domain(from_addr),
        reply_to_address=reply_addr.strip().lower(),
        reply_to_domain=_extract_domain(reply_addr),
        return_path_domain=_extract_domain(return_addr),
        authentication_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received_spf=[str(v) for v in msg.get_all("Received-SPF", [])],
        has_dkim_signature=bool(msg.get("DKIM-Signature")),
        received_hops=[str(v) for v in msg.get_all("Received", [])],
        text_body=text_body,
        html_body=html_body,
        anchors=anchors,
        plain_urls=plain_urls,
        attachments=attachments,
    )
