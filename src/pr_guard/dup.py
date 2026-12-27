"""Duplicate-PR check via the public GitHub API (no token required).

An optional GITHUB_TOKEN environment variable raises the rate limit; it is
sent as a header and never printed.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import urllib.error
import urllib.request

API = "https://api.github.com"
STOPWORDS = {
    "fix", "fixes", "fixed", "add", "adds", "update", "updates", "the",
    "a", "an", "to", "for", "of", "in", "on", "and", "or", "with",
    "when", "is", "are", "be", "this", "that", "it", "pr", "pull",
    "request", "chore", "feat", "docs", "refactor",
}


class DupError(Exception):
    pass


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {w for w in words if w not in STOPWORDS and len(w) > 2}


def similarity(title_a: str, title_b: str) -> float:
    """0..1 blend of token overlap (Jaccard) and string similarity."""
    ta, tb = _tokens(title_a), _tokens(title_b)
    jaccard = len(ta & tb) / len(ta | tb) if ta and tb else 0.0
    ratio = difflib.SequenceMatcher(
        None, title_a.lower(), title_b.lower()
    ).ratio()
    return round(max(jaccard, ratio * 0.9), 3)


def fetch_open_prs(owner: str, repo: str, opener=None, max_pages: int = 3) -> list[dict]:
    """Fetch open PRs (title/number/url/author). `opener` is injectable
    for tests: opener(url, headers) -> (status, body_bytes)."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "pr-guard",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    prs: list[dict] = []
    for page in range(1, max_pages + 1):
        url = (
            f"{API}/repos/{owner}/{repo}/pulls"
            f"?state=open&per_page=100&page={page}"
        )
        try:
            if opener is not None:
                status, body = opener(url, headers)
            else:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=20) as resp:
                    status, body = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read()
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise DupError(f"network error talking to GitHub: {e}") from e

        if status == 404:
            raise DupError(f"repository {owner}/{repo} not found (or private)")
        if status in (403, 429):
            raise DupError(
                "GitHub API rate limit hit. Set GITHUB_TOKEN to raise it, "
                "or wait and retry."
            )
        if status != 200:
            raise DupError(f"GitHub API returned HTTP {status}")
        try:
            batch = json.loads(body)
        except (ValueError, TypeError) as e:
            raise DupError("GitHub API returned invalid JSON") from e
        if not isinstance(batch, list):
            raise DupError("unexpected GitHub API response shape")
        prs.extend(batch)
        if len(batch) < 100:
            break
    return prs


def find_duplicates(
    owner: str,
    repo: str,
    title: str,
    threshold: float = 0.45,
    opener=None,
) -> list[dict]:
    """Open PRs whose titles look like the same change as `title`."""
    matches = []
    for pr in fetch_open_prs(owner, repo, opener=opener):
        score = similarity(title, pr.get("title", ""))
        if score >= threshold:
            matches.append(
                {
                    "number": pr.get("number"),
                    "title": pr.get("title", ""),
                    "url": pr.get("html_url", ""),
                    "author": (pr.get("user") or {}).get("login", ""),
                    "score": score,
                }
            )
    matches.sort(key=lambda m: -m["score"])
    return matches
