from pathlib import Path
import unittest
import subprocess
import logging
import io

from ara700.github import commit_and_push
from ara700.logging import sanitize, JsonFormatter
from ara700.security import SecurityError, preflight, scan_secrets


class SecurityTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / ".gitignore").write_text(".env\n.env.*\n")
        (self.root / "README.md").write_text("demo")

    def tearDown(self):
        self.temp.cleanup()

    def test_clean_project_passes(self):
        self.assertEqual(len(preflight(self.root)), 3)

    def test_github_token_is_blocked_without_leaking_value(self):
        (self.root / "config.py").write_text('TOKEN = "ghp_' + "A" * 36 + '"')
        with self.assertRaises(SecurityError) as caught:
            preflight(self.root)
        self.assertNotIn("ghp_", str(caught.exception))

    def test_env_file_is_blocked_even_when_ignored(self):
        (self.root / ".env").write_text("SECRET=hidden")
        self.assertTrue(any("blocked credential file" in x for x in scan_secrets(self.root)))

    def test_missing_env_rule_fails(self):
        (self.root / ".gitignore").write_text("__pycache__/\n")
        with self.assertRaisesRegex(SecurityError, ".gitignore"):
            preflight(self.root)

    def test_log_sanitizer_redacts_sensitive_fields_and_values(self):
        result = sanitize({"token": "secret-value", "message": "Authorization: Bearer abc123"})
        self.assertEqual(result["token"], "[REDACTED]")
        self.assertNotIn("abc123", result["message"])

    def test_commit_and_push_publish_matching_commit_to_remote(self):
        project = self.root / "project"
        project.mkdir()
        (project / ".gitignore").write_text(".env\n.env.*\n")
        (project / "README.md").write_text("Local publish integration test\n")
        bare = self.root / "remote.git"
        subprocess.run(["git", "init", "--bare", str(bare)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        logger = logging.getLogger("ara700-test")
        logger.handlers.clear()
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)

        commit = commit_and_push(project, str(bare), None, logger)
        remote = subprocess.check_output(["git", "--git-dir", str(bare), "rev-parse", "refs/heads/main"], text=True).strip()
        self.assertEqual(commit, remote)
        self.assertIn('"event": "initial_commit_created"', stream.getvalue())
        self.assertIn('"event": "push_completed"', stream.getvalue())


if __name__ == "__main__":
    unittest.main()
