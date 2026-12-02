"""CLI orchestrator and agent-callable entry point."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .github import PublishError, publish
from .logging import event, get_logger
from .security import SecurityError, preflight


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ara700", description="Securely validate and publish a project to GitHub.")
    p.add_argument("--source", type=Path, default=Path.cwd(), help="Project directory to publish (default: current directory)")
    p.add_argument("--repo", required=True, help="New repository name")
    p.add_argument("--description", default="Published with ARA 700", help="GitHub repository description")
    p.add_argument("--private", action="store_true", help="Create a private repository")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Run local preflight without GitHub or Git changes")
    mode.add_argument("--publish", action="store_true", help="Create the remote repository, initial commit, and push main")
    p.add_argument("--verbose", action="store_true", help="Include additional structured progress events")
    return p


def run(args: argparse.Namespace) -> int:
    logger = get_logger(args.verbose)
    root = args.source.resolve()
    event(logger, "generation_review_started", source=str(root), repository=args.repo)
    if shutil.which("git") is None:
        logger.error("Git is required but was not found.")
        return 2
    try:
        results = preflight(root)
        event(logger, "security_scan_passed", checks=results)
        if args.dry_run:
            event(logger, "dry_run_completed", github_changes=False, git_changes=False)
            print("DRY RUN OK — validation passed; GitHub and Git were not modified.")
            return 0
        if not args.publish:
            raise PublishError("Choose --dry-run or --publish explicitly.")
        url = publish(root, args.repo, args.description, args.private,
                      os.environ.get("GITHUB_USERNAME", ""), os.environ.get("GITHUB_TOKEN", ""),
                      logger)
        print(f"Published: {url}")
        return 0
    except (PublishError, SecurityError) as exc:
        logger.error(str(exc))
        return 1


def main() -> None:
    sys.exit(run(build_parser().parse_args()))


if __name__ == "__main__":
    main()
