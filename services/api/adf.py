"""Atlassian Document Format (ADF) to plain text converter, link extraction, and hashing.

ADF is Atlassian's JSON tree format used in Jira issue descriptions/comments and Confluence
`atlas_doc_format` bodies. This converter is intentionally defensive: empty, None, string,
or malformed inputs degrade gracefully without raising.
"""

import hashlib
import html
import re
from typing import Any

# Matches standard Confluence Cloud page URLs:
#   https://<site>/wiki/spaces/<SPACE>/pages/<PAGE_ID>(/optional-title)
#   https://<site>/wiki/pages/viewpage.action?pageId=<PAGE_ID>
_CONFLUENCE_PAGE_URL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/wiki/spaces/[^/\s]+/pages/(\d+)(?:[/?#]|$)"),
    re.compile(r"/wiki/pages/viewpage\.action\?[^#\s]*\bpageId=(\d+)\b"),
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def extract_confluence_page_id_from_url(url: str | None) -> str | None:
    if not url or not isinstance(url, str):
        return None
    for pat in _CONFLUENCE_PAGE_URL_PATTERNS:
        m = pat.search(url)
        if m:
            return m.group(1)
    return None


def _collect_urls_from_adf(node: Any, out: list[str]) -> None:
    if isinstance(node, list):
        for child in node:
            _collect_urls_from_adf(child, out)
        return
    if not isinstance(node, dict):
        return

    attrs = node.get("attrs")
    if isinstance(attrs, dict):
        url = attrs.get("url") or attrs.get("href")
        if isinstance(url, str) and url:
            out.append(url)

    marks = node.get("marks")
    if isinstance(marks, list):
        for mark in marks:
            if isinstance(mark, dict) and mark.get("type") == "link":
                m_attrs = mark.get("attrs")
                if isinstance(m_attrs, dict) and isinstance(m_attrs.get("href"), str):
                    out.append(m_attrs["href"])

    text_val = node.get("text")
    if isinstance(text_val, str) and "/wiki/" in text_val:
        for match in re.findall(r"https?://[^\s)\]>\"']+", text_val):
            out.append(match)

    content = node.get("content")
    if isinstance(content, list):
        for child in content:
            _collect_urls_from_adf(child, out)


def extract_confluence_page_ids_from_adf(doc: Any) -> list[str]:
    """Return deduplicated Confluence numeric page IDs referenced in an ADF tree."""
    urls: list[str] = []
    _collect_urls_from_adf(doc, urls)
    seen: set[str] = set()
    page_ids: list[str] = []
    for url in urls:
        pid = extract_confluence_page_id_from_url(url)
        if pid and pid not in seen:
            seen.add(pid)
            page_ids.append(pid)
    return page_ids


def _render_inline(nodes: Any) -> str:
    if not isinstance(nodes, list):
        return ""
    parts: list[str] = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        ntype = node.get("type")
        if ntype == "text":
            txt = str(node.get("text") or "")
            href = None
            marks = node.get("marks")
            if isinstance(marks, list):
                for mark in marks:
                    if isinstance(mark, dict) and mark.get("type") == "link":
                        attrs = mark.get("attrs")
                        if isinstance(attrs, dict) and isinstance(attrs.get("href"), str):
                            href = attrs["href"]
                            break
            if href and href not in txt:
                parts.append(f"{txt} ({href})")
            else:
                parts.append(txt)
        elif ntype == "hardBreak":
            parts.append("\n")
        elif ntype in ("inlineCard", "blockCard"):
            attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
            url = attrs.get("url")
            if isinstance(url, str) and url:
                parts.append(url)
        elif ntype == "mention":
            attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
            parts.append(str(attrs.get("text") or attrs.get("id") or ""))
        elif ntype == "emoji":
            attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
            parts.append(str(attrs.get("text") or attrs.get("shortName") or ""))
        elif isinstance(node.get("content"), list):
            parts.append(_render_inline(node["content"]))
    return "".join(parts)


def _render_block(node: Any, indent: int = 0) -> list[str]:
    if not isinstance(node, dict):
        return []
    ntype = node.get("type")
    content = node.get("content") if isinstance(node.get("content"), list) else []
    prefix = "  " * indent

    if ntype == "doc":
        lines: list[str] = []
        for child in content:
            lines.extend(_render_block(child, indent))
        return lines

    if ntype == "heading":
        attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
        level = attrs.get("level", 1)
        level = level if isinstance(level, int) and 1 <= level <= 6 else 1
        rendered = _render_inline(content).strip()
        return [f"{prefix}{'#' * level} {rendered}"] if rendered else []

    if ntype == "paragraph":
        rendered = _render_inline(content).strip()
        return [f"{prefix}{rendered}"] if rendered else []

    if ntype == "bulletList":
        lines = []
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "listItem":
                continue
            item_lines = _render_list_item(item, indent)
            if item_lines:
                lines.append(f"{prefix}- {item_lines[0].lstrip()}")
                lines.extend(item_lines[1:])
        return lines

    if ntype == "orderedList":
        lines = []
        attrs = node.get("attrs") if isinstance(node.get("attrs"), dict) else {}
        order = attrs.get("order", 1)
        idx = order if isinstance(order, int) and order >= 1 else 1
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "listItem":
                continue
            item_lines = _render_list_item(item, indent)
            if item_lines:
                lines.append(f"{prefix}{idx}. {item_lines[0].lstrip()}")
                lines.extend(item_lines[1:])
                idx += 1
        return lines

    if ntype == "codeBlock":
        rendered = _render_inline(content).strip("\n")
        return [rendered] if rendered else []

    if ntype == "blockquote":
        inner: list[str] = []
        for child in content:
            for line in _render_block(child, indent):
                inner.append(f"{prefix}> {line.lstrip()}")
        return inner

    if ntype in ("table", "tableRow"):
        lines = []
        for child in content:
            lines.extend(_render_block(child, indent))
        return lines

    if ntype in ("tableCell", "tableHeader"):
        cell_lines: list[str] = []
        for child in content:
            cell_lines.extend(_render_block(child, indent))
        return cell_lines

    if ntype == "rule":
        return [f"{prefix}---"]

    if ntype in ("blockCard", "inlineCard"):
        rendered = _render_inline([node]).strip()
        return [f"{prefix}{rendered}"] if rendered else []

    # Fallback: recurse into children if unknown container node.
    if content:
        lines = []
        for child in content:
            lines.extend(_render_block(child, indent))
        return lines
    return []


def _render_list_item(item: dict[str, Any], indent: int) -> list[str]:
    content = item.get("content") if isinstance(item.get("content"), list) else []
    lines: list[str] = []
    for child in content:
        if isinstance(child, dict) and child.get("type") in ("bulletList", "orderedList"):
            lines.extend(_render_block(child, indent + 1))
        else:
            lines.extend(_render_block(child, indent))
    return lines


def adf_to_text(doc: Any) -> str:
    """Convert an Atlassian Document Format (ADF) JSON object to normalized plain text."""
    if doc is None:
        return ""
    if isinstance(doc, str):
        return normalize_text(doc)
    if not isinstance(doc, dict):
        return ""
    lines = _render_block(doc)
    return normalize_text("\n".join(lines))


def html_to_text(storage_html: str | None) -> str:
    """Fallback plain-text extractor for Confluence storage XHTML."""
    if not storage_html or not isinstance(storage_html, str):
        return ""
    text = re.sub(r"</?(?:p|div|br|li|h[1-6]|tr)[^>]*>", "\n", storage_html, flags=re.IGNORECASE)
    text = _HTML_TAG_RE.sub(" ", text)
    text = html.unescape(text)
    return normalize_text(text)


def normalize_text(text: str) -> str:
    """Deterministic text normalization for stable content hashing."""
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned_lines = [re.sub(r"[ \t]+", " ", line).strip() for line in unified.split("\n")]
    collapsed = "\n".join(cleaned_lines)
    collapsed = re.sub(r"\n{3,}", "\n\n", collapsed)
    return collapsed.strip()


def normalize_and_hash(text: str) -> tuple[str, str]:
    """Return (normalized_text, sha256_hex)."""
    norm = normalize_text(text)
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    return norm, digest
