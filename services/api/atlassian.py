"""Atlassian REST client adapter (Jira v3 + Confluence v2, ID-only).

Design rules:
  * Protocol-based (`AtlassianClient`) so callers are decoupled from HTTP details.
  * Every outbound call uses explicit per-call timeouts, a shared total refresh budget
    (< 20s to stay safely under Forge's 25s UI remote limit), and a response byte cap.
  * Handles HTTP 429 with Retry-After and exponential backoff.
  * Maps 401/403/404 uniformly to `permission_denied` so inaccessible items are never
    leaked or reported as success.
  * Tokens are used only in-memory in request headers; never logged or persisted.
"""

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from services.api.adf import (
    adf_to_text,
    extract_confluence_page_id_from_url,
    extract_confluence_page_ids_from_adf,
    html_to_text,
)
from services.api.auth import ForgeContext
from services.api.errors import ApiError, ErrorCode

log = logging.getLogger("odin.api.atlassian")


@dataclass(frozen=True)
class JiraCommentData:
    id: str
    author: str | None
    body_text: str
    updated: str | None


@dataclass(frozen=True)
class JiraIssueData:
    key: str
    id: str
    summary: str
    description_text: str
    status: str | None
    labels: list[str]
    updated: str
    source_url: str | None
    comments: list[JiraCommentData] = field(default_factory=list)
    issue_links: list[str] = field(default_factory=list)
    confluence_page_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ConfluencePageData:
    id: str
    title: str
    body_text: str
    version_number: int
    last_modified: str | None
    source_url: str | None


class AtlassianClient(Protocol):
    async def fetch_jira_issue(
        self,
        *,
        api_base_url: str,
        issue_key: str,
        token: str,
        site_url: str | None = None,
        deadline: float | None = None,
    ) -> JiraIssueData: ...

    async def fetch_jira_remote_links(
        self,
        *,
        api_base_url: str,
        issue_key: str,
        token: str,
        deadline: float | None = None,
    ) -> list[str]: ...

    async def fetch_confluence_page(
        self,
        *,
        api_base_url: str,
        page_id: str,
        token: str,
        site_url: str | None = None,
        deadline: float | None = None,
    ) -> ConfluencePageData: ...

    async def check_source_access(
        self,
        *,
        jira_base_url: str | None,
        confluence_base_url: str | None,
        source_type: str,
        source_external_id: str,
        token: str,
        deadline: float | None = None,
    ) -> bool: ...

    async def check_jira_admin(
        self,
        *,
        jira_base_url: str | None,
        token: str,
        deadline: float | None = None,
    ) -> bool: ...


def compute_backoff_seconds(
    attempt: int,
    *,
    retry_after_header: str | None = None,
    base_seconds: float = 0.5,
    max_seconds: float = 4.0,
) -> float:
    """Compute bounded retry delay, honoring numeric Retry-After when present."""
    if retry_after_header is not None:
        try:
            parsed = float(retry_after_header.strip())
            if parsed >= 0:
                return min(parsed, max_seconds)
        except ValueError:
            pass
    return min(base_seconds * (2**attempt), max_seconds)


def api_base_urls_from_ctx(ctx: ForgeContext) -> tuple[str | None, str | None]:
    """Extract (jira_base_url, confluence_base_url) strictly from verified FIT claims."""
    jira_url: str | None = None
    confluence_url: str | None = None

    app_claim = ctx.claims.get("app") if isinstance(ctx.claims.get("app"), dict) else {}
    installation = (
        app_claim.get("installation") if isinstance(app_claim.get("installation"), dict) else {}
    )
    raw_contexts = installation.get("contexts")
    contexts = raw_contexts if isinstance(raw_contexts, list) else []
    for item in contexts:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").lower()
        base = item.get("apiBaseUrl")
        if isinstance(base, str) and base:
            if name == "jira" and not jira_url:
                jira_url = base.rstrip("/")
            elif name == "confluence" and not confluence_url:
                confluence_url = base.rstrip("/")

    api_base = app_claim.get("apiBaseUrl")
    if isinstance(api_base, str) and api_base:
        cleaned = api_base.rstrip("/")
        if "/ex/jira/" in cleaned and not jira_url:
            jira_url = cleaned
        elif "/ex/confluence/" in cleaned and not confluence_url:
            confluence_url = cleaned

    # If installed on the same Atlassian cloud site, derive sibling ex/ URL using verified cloud_id.
    if jira_url and not confluence_url and "/ex/jira/" in jira_url and ctx.cloud_id:
        confluence_url = jira_url.replace("/ex/jira/", "/ex/confluence/", 1)
    if confluence_url and not jira_url and "/ex/confluence/" in confluence_url and ctx.cloud_id:
        jira_url = confluence_url.replace("/ex/confluence/", "/ex/jira/", 1)

    return jira_url, confluence_url


class HttpAtlassianClient:
    """HTTP implementation of AtlassianClient with timeouts, byte caps, and 429 backoff."""

    def __init__(
        self,
        *,
        call_timeout_seconds: float = 5.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        max_retries: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep_fn: Any = asyncio.sleep,
    ) -> None:
        self._call_timeout = call_timeout_seconds
        self._max_bytes = max_response_bytes
        self._max_retries = max_retries
        self._transport = transport
        self._sleep = sleep_fn

    async def _get_json(
        self,
        url: str,
        *,
        token: str,
        params: dict[str, str] | None = None,
        deadline: float | None = None,
    ) -> Any:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        for attempt in range(self._max_retries + 1):
            timeout = self._call_timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0.1:
                    raise ApiError(
                        ErrorCode.SOURCE_UNAVAILABLE,
                        "Refresh time budget exceeded while contacting Atlassian",
                    )
                timeout = min(timeout, remaining)

            try:
                async with httpx.AsyncClient(
                    transport=self._transport,
                    timeout=httpx.Timeout(timeout),
                ) as client:
                    resp = await client.get(url, headers=headers, params=params)
            except httpx.TimeoutException as exc:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    "Upstream Atlassian request timed out",
                ) from exc
            except httpx.HTTPError as exc:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    "Upstream Atlassian request failed",
                ) from exc

            if resp.status_code == 429:
                if attempt >= self._max_retries:
                    raise ApiError(
                        ErrorCode.SOURCE_UNAVAILABLE,
                        "Upstream Atlassian rate limit exceeded",
                    )
                delay = compute_backoff_seconds(
                    attempt, retry_after_header=resp.headers.get("retry-after")
                )
                if deadline is not None and time.monotonic() + delay >= deadline:
                    raise ApiError(
                        ErrorCode.SOURCE_UNAVAILABLE,
                        "Upstream Atlassian rate limit retry would exceed refresh budget",
                    )
                await self._sleep(delay)
                continue

            if resp.status_code in (401, 403, 404):
                # Uniform error: never leak whether an inaccessible item exists.
                raise ApiError(
                    ErrorCode.PERMISSION_DENIED,
                    "Access to requested Atlassian source was denied or unavailable",
                )

            if resp.status_code >= 500:
                if attempt < self._max_retries:
                    delay = compute_backoff_seconds(attempt)
                    if deadline is None or time.monotonic() + delay < deadline:
                        await self._sleep(delay)
                        continue
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    f"Upstream Atlassian service returned HTTP {resp.status_code}",
                )

            if resp.status_code < 200 or resp.status_code >= 300:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    f"Unexpected Atlassian response HTTP {resp.status_code}",
                )

            content_length = resp.headers.get("content-length")
            too_large = (
                content_length
                and content_length.isdigit()
                and int(content_length) > self._max_bytes
            )
            if too_large:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    "Upstream Atlassian response exceeded maximum allowed payload size",
                )
            if len(resp.content) > self._max_bytes:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    "Upstream Atlassian response exceeded maximum allowed payload size",
                )

            try:
                return resp.json()
            except ValueError as exc:
                raise ApiError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    "Upstream Atlassian returned invalid JSON",
                ) from exc

        raise ApiError(ErrorCode.SOURCE_UNAVAILABLE, "Upstream Atlassian request exhausted retries")

    async def fetch_jira_issue(
        self,
        *,
        api_base_url: str,
        issue_key: str,
        token: str,
        site_url: str | None = None,
        deadline: float | None = None,
    ) -> JiraIssueData:
        url = f"{api_base_url.rstrip('/')}/rest/api/3/issue/{issue_key}"
        data = await self._get_json(
            url,
            token=token,
            params={"fields": "summary,description,status,labels,comment,issuelinks,updated"},
            deadline=deadline,
        )
        if not isinstance(data, dict):
            raise ApiError(ErrorCode.SOURCE_UNAVAILABLE, "Malformed Jira issue payload")

        fields = data.get("fields") if isinstance(data.get("fields"), dict) else {}
        summary = str(fields.get("summary") or "")
        description_adf = fields.get("description")
        description_text = adf_to_text(description_adf)
        status_obj = fields.get("status") if isinstance(fields.get("status"), dict) else {}
        status = str(status_obj.get("name")) if status_obj.get("name") else None
        raw_labels = fields.get("labels")
        labels = [str(lb) for lb in raw_labels] if isinstance(raw_labels, list) else []
        updated = str(fields.get("updated") or "")

        comments: list[JiraCommentData] = []
        comment_wrap = fields.get("comment") if isinstance(fields.get("comment"), dict) else {}
        raw_comments = comment_wrap.get("comments")
        if isinstance(raw_comments, list):
            for c in raw_comments:
                if not isinstance(c, dict):
                    continue
                author = c.get("author") if isinstance(c.get("author"), dict) else {}
                comments.append(
                    JiraCommentData(
                        id=str(c.get("id") or ""),
                        author=author.get("accountId") or author.get("displayName"),
                        body_text=adf_to_text(c.get("body")),
                        updated=c.get("updated"),
                    )
                )

        issue_links: list[str] = []
        raw_links = fields.get("issuelinks")
        if isinstance(raw_links, list):
            for link in raw_links:
                if not isinstance(link, dict):
                    continue
                for side in ("inwardIssue", "outwardIssue"):
                    linked = link.get(side)
                    if isinstance(linked, dict) and isinstance(linked.get("key"), str):
                        issue_links.append(linked["key"])

        page_ids = extract_confluence_page_ids_from_adf(description_adf)
        for c in raw_comments or []:
            if isinstance(c, dict):
                for pid in extract_confluence_page_ids_from_adf(c.get("body")):
                    if pid not in page_ids:
                        page_ids.append(pid)

        key = str(data.get("key") or issue_key)
        issue_url = f"{site_url.rstrip('/')}/browse/{key}" if site_url else None

        return JiraIssueData(
            key=key,
            id=str(data.get("id") or ""),
            summary=summary,
            description_text=description_text,
            status=status,
            labels=labels,
            updated=updated,
            source_url=issue_url,
            comments=comments,
            issue_links=issue_links,
            confluence_page_ids=page_ids,
        )

    async def fetch_jira_remote_links(
        self,
        *,
        api_base_url: str,
        issue_key: str,
        token: str,
        deadline: float | None = None,
    ) -> list[str]:
        """Return deduplicated Confluence page IDs from Jira remote links."""
        url = f"{api_base_url.rstrip('/')}/rest/api/3/issue/{issue_key}/remotelink"
        data = await self._get_json(url, token=token, deadline=deadline)
        if not isinstance(data, list):
            return []
        page_ids: list[str] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            obj = entry.get("object") if isinstance(entry.get("object"), dict) else {}
            link_url = obj.get("url")
            pid = extract_confluence_page_id_from_url(link_url)
            if not pid:
                # Jira Confluence remote links also carry globalId: appId=...&pageId=<id>
                global_id = str(entry.get("globalId") or "")
                for part in global_id.split("&"):
                    if part.startswith("pageId=") and part[7:].isdigit():
                        pid = part[7:]
                        break
            if pid and pid not in page_ids:
                page_ids.append(pid)
        return page_ids

    async def fetch_confluence_page(
        self,
        *,
        api_base_url: str,
        page_id: str,
        token: str,
        site_url: str | None = None,
        deadline: float | None = None,
    ) -> ConfluencePageData:
        """Fetch a Confluence page by numeric ID only (no space or title lookup)."""
        url = f"{api_base_url.rstrip('/')}/wiki/api/v2/pages/{page_id}"
        data = await self._get_json(
            url,
            token=token,
            params={"body-format": "atlas_doc_format"},
            deadline=deadline,
        )
        if not isinstance(data, dict):
            raise ApiError(ErrorCode.SOURCE_UNAVAILABLE, "Malformed Confluence page payload")

        body_obj = data.get("body") if isinstance(data.get("body"), dict) else {}
        body_text = ""
        adf_section = body_obj.get("atlas_doc_format")
        if isinstance(adf_section, dict) and adf_section.get("value"):
            raw_val = adf_section["value"]
            if isinstance(raw_val, str):
                try:
                    body_text = adf_to_text(json.loads(raw_val))
                except ValueError:
                    body_text = adf_to_text(raw_val)
            else:
                body_text = adf_to_text(raw_val)
        elif isinstance(body_obj.get("storage"), dict) and body_obj["storage"].get("value"):
            body_text = html_to_text(str(body_obj["storage"]["value"]))

        ver = data.get("version") if isinstance(data.get("version"), dict) else {}
        version_number = int(ver.get("number") or 1)
        last_modified = ver.get("createdAt")
        links = data.get("_links") if isinstance(data.get("_links"), dict) else {}
        webui = links.get("webui")
        page_url = None
        if isinstance(webui, str) and webui and site_url:
            base = site_url.rstrip("/")
            if webui.startswith("/wiki"):
                page_url = f"{base}{webui}"
            else:
                page_url = f"{base}/wiki{webui}"

        return ConfluencePageData(
            id=str(data.get("id") or page_id),
            title=str(data.get("title") or ""),
            body_text=body_text,
            version_number=version_number,
            last_modified=str(last_modified) if last_modified else None,
            source_url=page_url,
        )

    async def check_source_access(
        self,
        *,
        jira_base_url: str | None,
        confluence_base_url: str | None,
        source_type: str,
        source_external_id: str,
        token: str,
        deadline: float | None = None,
    ) -> bool:
        """Confirm caller's token can still view a source (lightweight metadata check)."""
        try:
            if source_type == "jira_issue" and jira_base_url:
                await self._get_json(
                    f"{jira_base_url.rstrip('/')}/rest/api/3/issue/{source_external_id}",
                    token=token,
                    params={"fields": "summary"},
                    deadline=deadline,
                )
                return True
            if source_type == "confluence_page" and confluence_base_url:
                await self._get_json(
                    f"{confluence_base_url.rstrip('/')}/wiki/api/v2/pages/{source_external_id}",
                    token=token,
                    deadline=deadline,
                )
                return True
        except ApiError:
            return False
        return False

    async def check_jira_admin(
        self,
        *,
        jira_base_url: str | None,
        token: str,
        deadline: float | None = None,
    ) -> bool:
        """Verify caller has Jira ADMINISTER permission via `/rest/api/3/mypermissions`.

        Uses the existing `read:jira-work` scope (no new scopes required).
        """
        if not jira_base_url or not token:
            return False
        try:
            data = await self._get_json(
                f"{jira_base_url.rstrip('/')}/rest/api/3/mypermissions",
                token=token,
                params={"permissions": "ADMINISTER"},
                deadline=deadline,
            )
        except ApiError:
            return False
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        admin_perm = perms.get("ADMINISTER") if isinstance(perms.get("ADMINISTER"), dict) else {}
        return admin_perm.get("havePermission") is True
