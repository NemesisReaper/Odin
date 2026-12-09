"""Unit tests: ADF-to-text converter, Confluence link extraction, hash normalization, backoff."""

from services.api.adf import (
    adf_to_text,
    extract_confluence_page_id_from_url,
    extract_confluence_page_ids_from_adf,
    html_to_text,
    normalize_and_hash,
)
from services.api.atlassian import compute_backoff_seconds


def test_adf_headings_lists_and_links() -> None:
    doc = {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "heading",
                "attrs": {"level": 2},
                "content": [{"type": "text", "text": "Architecture"}],
            },
            {
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "See "},
                    {
                        "type": "text",
                        "text": "Auth Service Architecture",
                        "marks": [
                            {
                                "type": "link",
                                "attrs": {
                                    "href": "https://odin-labs.atlassian.net/wiki/spaces/ODIN/pages/12345/Auth"
                                },
                            }
                        ],
                    },
                ],
            },
            {
                "type": "bulletList",
                "content": [
                    {
                        "type": "listItem",
                        "content": [
                            {"type": "paragraph", "content": [{"type": "text", "text": "Bullet A"}]}
                        ],
                    },
                    {
                        "type": "listItem",
                        "content": [
                            {"type": "paragraph", "content": [{"type": "text", "text": "Bullet B"}]}
                        ],
                    },
                ],
            },
            {
                "type": "orderedList",
                "content": [
                    {
                        "type": "listItem",
                        "content": [
                            {"type": "paragraph", "content": [{"type": "text", "text": "Step one"}]}
                        ],
                    },
                    {
                        "type": "listItem",
                        "content": [
                            {"type": "paragraph", "content": [{"type": "text", "text": "Step two"}]}
                        ],
                    },
                ],
            },
            {
                "type": "paragraph",
                "content": [
                    {
                        "type": "inlineCard",
                        "attrs": {
                            "url": "https://odin-labs.atlassian.net/wiki/spaces/ODIN/pages/67890"
                        },
                    }
                ],
            },
        ],
    }

    text = adf_to_text(doc)
    assert "## Architecture" in text
    expected_link = (
        "Auth Service Architecture "
        "(https://odin-labs.atlassian.net/wiki/spaces/ODIN/pages/12345/Auth)"
    )
    assert expected_link in text
    assert "- Bullet A" in text
    assert "- Bullet B" in text
    assert "1. Step one" in text
    assert "2. Step two" in text
    assert extract_confluence_page_ids_from_adf(doc) == ["12345", "67890"]


def test_adf_empty_and_malformed_inputs() -> None:
    assert adf_to_text(None) == ""
    assert adf_to_text("") == ""
    assert adf_to_text({}) == ""
    assert adf_to_text(12345) == ""
    assert adf_to_text({"type": "doc", "content": "not-a-list"}) == ""
    unknown_doc = {
        "type": "unknown",
        "content": [{"type": "paragraph", "content": [{"type": "text", "text": "ok"}]}],
    }
    assert adf_to_text(unknown_doc) == "ok"


def test_confluence_url_extraction_variants() -> None:
    assert (
        extract_confluence_page_id_from_url(
            "https://odin-labs.atlassian.net/wiki/spaces/ODIN/pages/987654/Decision"
        )
        == "987654"
    )
    assert (
        extract_confluence_page_id_from_url(
            "https://odin-labs.atlassian.net/wiki/pages/viewpage.action?pageId=112233&foo=bar"
        )
        == "112233"
    )
    assert extract_confluence_page_id_from_url("https://example.com/not-confluence") is None
    assert html_to_text("<p>Hello <b>world</b></p>") == "Hello world"


def test_hash_normalization_is_deterministic() -> None:
    norm1, h1 = normalize_and_hash("Line 1  \r\n\r\n\r\nLine 2\t  ")
    norm2, h2 = normalize_and_hash("Line 1\n\nLine 2")
    assert norm1 == norm2 == "Line 1\n\nLine 2"
    assert h1 == h2


def test_backoff_logic_honors_retry_after_and_caps() -> None:
    assert compute_backoff_seconds(0, retry_after_header="2", max_seconds=4.0) == 2.0
    assert compute_backoff_seconds(0, retry_after_header="99", max_seconds=4.0) == 4.0
    assert compute_backoff_seconds(0, retry_after_header="not-a-number", base_seconds=0.5) == 0.5
    assert compute_backoff_seconds(1, base_seconds=0.5, max_seconds=4.0) == 1.0
    assert compute_backoff_seconds(2, base_seconds=0.5, max_seconds=4.0) == 2.0
    assert compute_backoff_seconds(5, base_seconds=0.5, max_seconds=4.0) == 4.0
