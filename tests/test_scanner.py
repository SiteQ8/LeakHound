import os
import tempfile
import unittest

from leakhound.findings import mask_secret
from leakhound.scanner import Config, scan_paths, scan_text


class TestScanner(unittest.TestCase):
    def _write(self, root, rel, content):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def test_finds_secrets_in_file(self):
        with tempfile.TemporaryDirectory() as root:
            self._write(root, "config.env",
                        "GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz\n"
                        "-----BEGIN RSA PRIVATE KEY-----\n")
            findings = scan_paths(Config(paths=[root]))
            ids = {f.rule_id for f in findings}
            self.assertIn("github_pat", ids)
            self.assertIn("private_key", ids)

    def test_allow_marker_suppresses(self):
        with tempfile.TemporaryDirectory() as root:
            self._write(root, "config.env",
                        "GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz  # leakhound:allow\n")
            findings = scan_paths(Config(paths=[root]))
            self.assertEqual(findings, [])

    def test_ignore_file_excludes_path(self):
        with tempfile.TemporaryDirectory() as root:
            self._write(root, "secrets/leak.env",
                        "GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz\n")
            self._write(root, ".leakhoundignore", "secrets/\n")
            findings = scan_paths(Config(paths=[root]))
            self.assertEqual(findings, [])

    def test_binary_is_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "blob.bin")
            with open(path, "wb") as fh:
                fh.write(b"\x00\x01ghp_0123456789abcdefghijklmnopqrstuvwxyz")
            findings = scan_paths(Config(paths=[root]))
            self.assertEqual(findings, [])

    def test_masking_hides_middle(self):
        with tempfile.TemporaryDirectory() as root:
            self._write(root, "config.env",
                        "GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz\n")
            findings = scan_paths(Config(paths=[root]))
            masked = findings[0].masked()
            self.assertTrue(masked.startswith("ghp_"))
            self.assertIn("*", masked)
            self.assertNotEqual("ghp_0123456789abcdefghijklmnopqrstuvwxyz", masked)

    def test_masking_shows_a_third_at_most_and_never_more_than_four(self):
        secret = "q8Zt4LmP2xW7vK1sB9nD3fH6jR0yC5aE"
        for n in range(1, len(secret) + 1):
            shown = mask_secret(secret[:n]).replace("*", "")
            self.assertLessEqual(len(shown), min(n / 3, 4), n)
            self.assertTrue(secret.startswith(shown))
        self.assertEqual(mask_secret("hunter2"), "hu*****")


class TestEnvFiles(unittest.TestCase):
    def found(self, path, line):
        return [(f.rule_id, f.secret) for f in scan_text(path, line, Config())]

    def test_value_without_quotes(self):
        for path in (".env", ".env.local", "deploy/production.env", ".envrc"):
            for line in ("DB_PASSWORD=q8Zt4LmP2x", "export API_TOKEN = q8Zt4LmP2x   # rotate in March"):
                self.assertEqual(self.found(path, line), [("generic_secret_assignment", "q8Zt4LmP2x")], (path, line))

    def test_one_finding_for_a_key_with_a_rule_of_its_own(self):
        line = "GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz"
        self.assertEqual([rule for rule, _ in self.found(".env", line)], ["github_pat"])

    def test_not_a_secret(self):
        for line in ("DB_PASSWORD=${POSTGRES_PASSWORD}", "DB_PASSWORD=$(cat /run/secrets/db)", "API_KEY=your_api_key_here",
                     "DB_PASSWORD=", "TOKEN_URL=https://login.example.com/oauth/token"):
            self.assertEqual(self.found(".env", line), [], line)

    def test_code_is_not_read_that_way(self):
        self.assertEqual(self.found("settings.py", "    password=settings.DB_PASSWORD,"), [])


if __name__ == "__main__":
    unittest.main()
