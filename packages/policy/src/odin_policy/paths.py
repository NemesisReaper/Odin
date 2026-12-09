"""Pure resource path normalization and segment-aware overlap checks (no I/O)."""

import re
import unicodedata

MAX_REPO_LENGTH = 128
MAX_PATH_LENGTH = 512
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_REPO_ALLOWED_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class InvalidResourcePathError(ValueError):
    """Raised when a repo or resource path violates normalization safety rules."""


def _normalize_repo(repo: str, *, case_insensitive: bool = True) -> str:
    if not isinstance(repo, str) or not repo:
        raise InvalidResourcePathError("Repository identifier must be a non-empty string")
    if "\x00" in repo or "\\" in repo or "/" in repo or ".." in repo:
        raise InvalidResourcePathError("Repository identifier contains forbidden characters")
    if len(repo) > MAX_REPO_LENGTH:
        raise InvalidResourcePathError("Repository identifier exceeds maximum length")
    nfc = unicodedata.normalize("NFC", repo).strip()
    if not nfc or not _REPO_ALLOWED_RE.match(nfc):
        raise InvalidResourcePathError("Repository identifier contains invalid characters")
    return nfc.casefold() if case_insensitive else nfc


def normalize_relative_path(
    path: str,
    *,
    case_insensitive: bool = True,
    max_length: int = MAX_PATH_LENGTH,
) -> str:
    """Validate and normalize a repository-relative path (no repo prefix).

    Rejects: absolute paths, `..` segments, null bytes, backslashes, empty paths,
    and over-long paths. Collapses `.` and duplicate slashes, applies Unicode NFC,
    strips trailing slashes, and casefolds by default.
    """
    if not isinstance(path, str) or not path:
        raise InvalidResourcePathError("Resource path must be a non-empty string")
    if len(path) > max_length:
        raise InvalidResourcePathError(f"Resource path exceeds maximum length ({max_length})")
    if "\x00" in path:
        raise InvalidResourcePathError("Resource path must not contain null bytes")
    if "\\" in path:
        raise InvalidResourcePathError("Resource path must not contain backslashes")
    if path.startswith("/") or _DRIVE_PREFIX_RE.match(path):
        raise InvalidResourcePathError("Absolute paths are not allowed")

    nfc = unicodedata.normalize("NFC", path)
    # Reject control characters (newlines, tabs, etc.).
    if any(ord(ch) < 32 for ch in nfc):
        raise InvalidResourcePathError("Resource path must not contain control characters")

    # Collapse duplicate slashes and strip trailing slash.
    collapsed = re.sub(r"/+", "/", nfc).rstrip("/")
    if not collapsed:
        raise InvalidResourcePathError("Resource path is empty after normalization")

    raw_segments = collapsed.split("/")
    out_segments: list[str] = []
    for seg in raw_segments:
        if seg == "" or seg.strip() == "":
            raise InvalidResourcePathError("Resource path contains empty segment")
        if seg == "..":
            raise InvalidResourcePathError("Parent traversal ('..') is not allowed")
        if seg == ".":
            continue
        out_segments.append(seg.casefold() if case_insensitive else seg)

    if not out_segments:
        raise InvalidResourcePathError("Resource path resolves to empty root")

    return "/".join(out_segments)


def normalize_resource_path(
    repo: str,
    path: str,
    *,
    case_insensitive: bool = True,
    max_length: int = MAX_PATH_LENGTH,
) -> str:
    """Return canonical `<repo>:<normalized_path>` identifier."""
    norm_repo = _normalize_repo(repo, case_insensitive=case_insensitive)
    norm_path = normalize_relative_path(
        path,
        case_insensitive=case_insensitive,
        max_length=max_length,
    )
    return f"{norm_repo}:{norm_path}"


def _split_canonical(value: str, *, case_insensitive: bool) -> tuple[str | None, list[str]]:
    if ":" in value:
        repo_part, rel_part = value.split(":", 1)
        norm_repo = _normalize_repo(repo_part, case_insensitive=case_insensitive)
        norm_rel = normalize_relative_path(rel_part, case_insensitive=case_insensitive)
    else:
        norm_repo = None
        norm_rel = normalize_relative_path(value, case_insensitive=case_insensitive)

    segments = norm_rel.split("/")
    # Directory glob suffixes (`/**` or `/*`) scope the directory prefix itself.
    while segments and segments[-1] in ("**", "*"):
        segments.pop()
    return norm_repo, segments


def paths_overlap(a: str, b: str, *, case_insensitive: bool = True) -> bool:
    """Segment-aware overlap check (equal, ancestor, or descendant).

    `services/auth` overlaps `services/auth/login.py` and `services/auth/**`,
    but does NOT overlap `services/authz`.
    """
    repo_a, segs_a = _split_canonical(a, case_insensitive=case_insensitive)
    repo_b, segs_b = _split_canonical(b, case_insensitive=case_insensitive)

    if repo_a is not None and repo_b is not None and repo_a != repo_b:
        return False

    # Empty segments after stripping `**` means repo-root wildcard (overlaps everything in repo).
    if not segs_a or not segs_b:
        return True

    shorter, longer = (segs_a, segs_b) if len(segs_a) <= len(segs_b) else (segs_b, segs_a)
    return longer[: len(shorter)] == shorter
