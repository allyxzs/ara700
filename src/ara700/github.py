"""GitHub REST and Git operations with transient authentication."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from .logging import event
from .security import preflight

API = "https://api.github.com"


class PublishError(RuntimeError):
    pass


def _request(method: str, url: str, token: str, payload: dict | None = None) -> tuple[int, dict | None]:
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ARA-700",
        **({"Content-Type": "application/json"} if body else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            data = response.read()
            return response.status, json.loads(data) if data else None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, None
        raise PublishError(f"GitHub API returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError):
        raise PublishError("GitHub API request failed; check network connectivity.") from None


def _git(root: Path, args: list[str], *, auth_header: str | None = None,
         capture: bool = False, stage: str | None = None) -> str:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Keep auth material out of .git/config and process arguments. Git receives it only
    # through a one-process environment config, then the environment is discarded.
    if auth_header:
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0": auth_header})
    result = subprocess.run(["git", *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        err = result.stderr.lower()
        if "nothing to commit" in err:
            raise PublishError("No project files are available to commit.")
        label = stage or args[0]
        raise PublishError(f"Git {label} failed (exit {result.returncode}). Output was omitted to protect sensitive data.")
    return result.stdout.strip() if capture else ""


def commit_and_push(root: Path, remote_url: str, token: str | None, logger) -> str:
    """Create the initial commit, push main, and verify the remote ref."""
    root = root.resolve()
    if (root / ".git").exists():
        raise PublishError("Directory is already a Git repository. Refusing to alter existing Git state.")
    _git(root, ["init", "-b", "main"], stage="repository initialization")
    _git(root, ["config", "user.name", "ARA 700"])
    _git(root, ["config", "user.email", "ara700@users.noreply.github.com"])
    _git(root, ["remote", "add", "origin", remote_url])
    preflight(root)
    event(logger, "staging_started")
    _git(root, ["add", "--all"], stage="staging")
    _git(root, ["diff", "--cached", "--check"], stage="staged diff validation")
    event(logger, "commit_started")
    _git(root, ["commit", "-m", "Initial commit"], stage="initial commit")
    commit = _git(root, ["rev-parse", "--verify", "HEAD"], capture=True, stage="commit verification")
    if not commit or len(commit) < 40:
        raise PublishError("Git did not produce a verifiable initial commit.")
    event(logger, "initial_commit_created", commit=commit)

    auth = None
    if token:
        auth = "AUTHORIZATION: basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()
    event(logger, "push_started", branch="main")
    _git(root, ["push", "-u", "origin", "main"], auth_header=auth, stage="push")
    advertised = _git(root, ["ls-remote", "--heads", "origin", "refs/heads/main"],
                      auth_header=auth, capture=True, stage="remote push verification")
    if not any(line.split()[0] == commit for line in advertised.splitlines() if line.split()):
        raise PublishError("Push command completed, but GitHub did not advertise the expected main commit.")
    event(logger, "push_completed", branch="main", commit=commit)
    return commit


def publish(root: Path, repo: str, description: str, private: bool, username: str, token: str,
            logger) -> str:
    if not username or not token:
        raise PublishError("GITHUB_USERNAME and GITHUB_TOKEN are required for a real publish.")
    safe_username = username.strip()
    if not safe_username or "/" in safe_username or "@" in safe_username:
        raise PublishError("GITHUB_USERNAME must be a GitHub account name.")
    if not repo or not all(c.isalnum() or c in "-_" for c in repo):
        raise PublishError("Repository name may contain only letters, numbers, hyphens, and underscores.")
    root = root.resolve()
    if (root / ".git").exists():
        raise PublishError("Directory is already a Git repository. Refusing to alter existing Git state.")
    event(logger, "security_scan_started")
    preflight(root)
    event(logger, "security_scan_passed")

    status, existing = _request("GET", f"{API}/repos/{safe_username}/{repo}", token)
    if status != 404:
        raise PublishError("Destination repository already exists. Refusing to modify it.")
    event(logger, "repository_absence_confirmed", repository=f"{safe_username}/{repo}")
    status, created = _request("POST", f"{API}/user/repos", token,
                               {"name": repo, "description": description, "private": private, "auto_init": False})
    if status not in (200, 201) or not created:
        raise PublishError("GitHub repository creation did not return a repository.")
    event(logger, "repository_created", repository=f"{safe_username}/{repo}", visibility="private" if private else "public")

    commit = commit_and_push(root, f"https://github.com/{safe_username}/{repo}.git", token, logger)
    event(logger, "repository_publish_verified", repository=f"{safe_username}/{repo}", commit=commit)
    return f"https://github.com/{safe_username}/{repo}"
