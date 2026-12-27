import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pr_guard.dup import DupError, find_duplicates, similarity  # noqa: E402

SAMPLE = [
    {
        "number": 12,
        "title": "Fix separatorcase duplicating a trailing separator",
        "html_url": "https://github.com/o/r/pull/12",
        "user": {"login": "alice"},
    },
    {
        "number": 13,
        "title": "Add dark mode toggle to settings page",
        "html_url": "https://github.com/o/r/pull/13",
        "user": {"login": "bob"},
    },
]


def fake_opener(status=200, payload=None):
    def opener(url, headers):
        return status, json.dumps(SAMPLE if payload is None else payload).encode()

    return opener


class TestSimilarity(unittest.TestCase):
    def test_near_identical_titles_score_high(self):
        score = similarity(
            "Fix separatorcase trailing separator duplication",
            "Fix separatorcase duplicating a trailing separator",
        )
        self.assertGreaterEqual(score, 0.45)

    def test_unrelated_titles_score_low(self):
        score = similarity(
            "Fix separatorcase trailing separator",
            "Add dark mode toggle to settings page",
        )
        self.assertLess(score, 0.45)


class TestFindDuplicates(unittest.TestCase):
    def test_finds_match_only(self):
        matches = find_duplicates(
            "o", "r",
            "Fix separatorcase duplicating trailing separator",
            opener=fake_opener(),
        )
        self.assertEqual([m["number"] for m in matches], [12])
        self.assertEqual(matches[0]["author"], "alice")

    def test_no_match(self):
        matches = find_duplicates(
            "o", "r", "Improve websocket reconnect backoff",
            opener=fake_opener(),
        )
        self.assertEqual(matches, [])

    def test_404_raises_plain_error(self):
        with self.assertRaises(DupError):
            find_duplicates("o", "nope", "x", opener=fake_opener(404, {}))

    def test_rate_limit_raises_plain_error(self):
        with self.assertRaises(DupError):
            find_duplicates("o", "r", "x", opener=fake_opener(403, {}))


if __name__ == "__main__":
    unittest.main()
