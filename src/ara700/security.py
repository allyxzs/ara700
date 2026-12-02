"""Preflight checks that must pass before staging a project."""
from __future__ import annotations

import re
from pathlib import Path

BLOCKED_FILES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"}
SECRET_PATTERNS = {
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "credential URL": re.compile(r"https?://[^\s/:@]+:[^\s/@]+@", re.IGNORECASE),
    "connection string": re.compile(r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s]+"),
}


class SecurityError(ValueError):
    """Raised when a project fails a required safety preflight."""


def _is_ignored_by_gitignore(root: Path, relative: str) -> bool:
    """Conservative subset of gitignore matching for mandatory secret paths."""
    rules: list[str] = []
    for ignore in (root / ".gitignore",):
        if ignore.exists():
            rules.extend(line.strip() for line in ignore.read_text(encoding="utf-8", errors="replace").splitlines()
                         if line.strip() and not line.lstrip().startswith("#") and not line.startswith("!"))
    name = Path(relative).name
    return any(rule.rstrip("/") in (relative, name) or rule == "*.env" and name.endswith(".env") for rule in rules)


def validate_gitignore(root: Path) -> None:
    path = root / ".gitignore"
    if not path.is_file():
        raise SecurityError("A .gitignore file is required and must exclude .env files.")
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = {line.strip() for line in text.splitlines()}
    if ".env" not in lines and ".env*" not in lines and "*.env" not in lines:
        raise SecurityError(".gitignore must explicitly exclude .env files (for example: .env and .env.*).")


def scan_secrets(root: Path) -> list[str]:
    """Return findings without echoing file contents or secret values."""
    findings: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts or any(part in {".venv", "venv", "node_modules", "__pycache__"} for part in path.parts):
            continue
        rel = path.relative_to(root).as_posix()
        if path.name in BLOCKED_FILES or (path.name.startswith(".env.") and path.name != ".env.example"):
            findings.append(f"blocked credential file: {rel}")
            continue
        if _is_ignored_by_gitignore(root, rel):
            continue
        if path.stat().st_size > 2_000_000:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(content):
                findings.append(f"{label} pattern: {rel}")
    return findings


def preflight(root: Path) -> list[str]:
    root = root.resolve()
    if not root.is_dir():
        raise SecurityError("Project directory does not exist.")
    validate_gitignore(root)
    findings = scan_secrets(root)
    if findings:
        raise SecurityError("Security scan blocked staging: " + "; ".join(findings))
    return [".gitignore verified", "secret scan passed", "credential files absent"]
