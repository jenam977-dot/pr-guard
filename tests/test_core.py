import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pr_guard.core import scan_path, scan_text  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def rules(findings):
    return {f.rule for f in findings}


class TestScanText(unittest.TestCase):
    def test_pwn_request_is_critical(self):
        text = (ROOT / "examples" / "vulnerable-workflow.yml").read_text()
        findings = scan_text(text, "vuln.yml")
        self.assertIn("PG001", rules(findings))
        crit = [f for f in findings if f.rule == "PG001"][0]
        self.assertEqual(crit.severity, "critical")

    def test_vulnerable_example_flags_expected_rules(self):
        text = (ROOT / "examples" / "vulnerable-workflow.yml").read_text()
        found = rules(scan_text(text, "vuln.yml"))
        self.assertTrue({"PG001", "PG004", "PG005", "PG006", "PG009"} <= found)

    def test_safe_example_is_clean(self):
        text = (ROOT / "examples" / "safe-workflow.yml").read_text()
        self.assertEqual(scan_text(text, "safe.yml"), [])

    def test_pr_target_secrets_without_head_checkout(self):
        text = (
            "on: pull_request_target\npermissions:\n  contents: read\n"
            "jobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: ./label.sh\n"
            "        env:\n          KEY: ${{ secrets.API_KEY }}\n"
        )
        found = rules(scan_text(text))
        self.assertIn("PG002", found)
        self.assertNotIn("PG001", found)

    def test_workflow_run_with_artifact(self):
        text = (
            "on:\n  workflow_run:\n    workflows: [CI]\n"
            "permissions:\n  contents: read\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/download-artifact@"
            "d3f86a106a0bac598ac4a5412654f10c265a75c9\n"
        )
        self.assertIn("PG003", rules(scan_text(text)))

    def test_write_all_is_high(self):
        text = "on: push\npermissions: write-all\njobs: {}\n"
        f = [x for x in scan_text(text) if x.rule == "PG004"]
        self.assertEqual(f[0].severity, "high")

    def test_missing_permissions_is_medium(self):
        text = "on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
        f = [x for x in scan_text(text) if x.rule == "PG004"]
        self.assertEqual(f[0].severity, "medium")

    def test_unpinned_branch_action_is_medium_tag_is_low(self):
        text = (
            "on: push\npermissions:\n  contents: read\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: foo/bar@main\n"
            "      - uses: foo/baz@v1\n"
            "      - uses: ./local-action\n"
        )
        f = [x for x in scan_text(text) if x.rule == "PG005"]
        self.assertEqual(len(f), 2)
        self.assertEqual({x.severity for x in f}, {"medium", "low"})

    def test_script_injection_in_block_and_inline(self):
        text = (
            "on: pull_request\npermissions:\n  contents: read\njobs:\n"
            "  x:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: |\n"
            "          echo \"${{ github.event.issue.title }}\"\n"
            "      - run: echo ${{ github.head_ref }}\n"
            "      - name: safe via env\n"
            "        env:\n"
            "          T: ${{ github.event.issue.title }}\n"
            "        run: echo \"$T\"\n"
        )
        f = [x for x in scan_text(text) if x.rule == "PG006"]
        self.assertEqual(len(f), 2)

    def test_curl_pipe_shell(self):
        text = (
            "on: push\npermissions:\n  contents: read\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: curl -fsSL https://example.com/i.sh | bash\n"
        )
        self.assertIn("PG008", rules(scan_text(text)))

    def test_self_hosted_on_pr(self):
        text = (
            "on: pull_request\npermissions:\n  contents: read\njobs:\n"
            "  x:\n    runs-on: [self-hosted, linux]\n    steps:\n"
            "      - run: make test\n"
        )
        self.assertIn("PG010", rules(scan_text(text)))


class TestScanPath(unittest.TestCase):
    def test_scans_repo_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                (ROOT / "examples" / "vulnerable-workflow.yml").read_text()
            )
            findings, files = scan_path(tmp)
            self.assertEqual(len(files), 1)
            self.assertIn("PG001", rules(findings))
            self.assertTrue(findings[0].file.endswith("ci.yml"))


if __name__ == "__main__":
    unittest.main()
