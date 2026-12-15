"""Choose affected CI work without granting pull requests any extra permissions."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

FLAGS = (
    "backend", "postgres", "frontend", "browser", "burp",
    "backend_image", "frontend_image",
)
CI_FLAGS = ("backend", "postgres", "frontend", "browser", "burp")
DOC_FILES = {
    "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "frontend/README.md", "integrations/vardr-burp/README.md",
    "scripts/integration/README.md",
}
BACKEND_NON_IMAGE = {
    "backend/requirements-dev.txt", "backend/pyproject.toml",
    "backend/.python-version", "backend/.env.example", "backend/.gitignore",
}


def select(paths: list[str] | None, *, event: str = "") -> dict[str, bool]:
    # An unavailable comparison or an unknown input must never hide a check.
    if not paths:
        return dict.fromkeys(FLAGS, True)
    selected = dict.fromkeys(FLAGS, False)
    for path in paths:
        # Root policy is outside both Docker contexts. Secret scanning runs unconditionally.
        if path in {".github/dependabot.yml", ".gitleaks.toml", ".gitleaksignore", "DCO.txt", ".gitignore"}:
            continue
        if path in DOC_FILES or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path == ".github/workflows/ci.yml":
            for flag in CI_FLAGS:
                selected[flag] = True
        elif path == ".github/workflows/containers.yml":
            selected["backend_image"] = selected["frontend_image"] = True
        elif path.startswith("backend/"):
            selected["backend"] = selected["postgres"] = True
            tests_only = path.startswith(("backend/tests/", "backend/postgres_tests/"))
            if not tests_only:
                selected["browser"] = True
            # These files are explicitly excluded by backend/.dockerignore.
            if not tests_only and path not in BACKEND_NON_IMAGE:
                selected["backend_image"] = True
        elif path.startswith("frontend/"):
            selected["frontend"] = selected["browser"] = True
            # Browser fixtures are not in the image's allowlisted build context.
            if not path.startswith(("frontend/e2e/", "frontend/e2e-local/")) and path not in {
                "frontend/.env.example", "frontend/.gitignore",
            }:
                selected["frontend_image"] = True
        elif path.startswith("integrations/vardr-burp/"):
            selected["burp"] = True
        elif path in {"scripts/browser_backend.py", "scripts/browser_local_backend.py"}:
            selected["browser"] = True
        elif path.startswith("scripts/integration/"):
            selected["postgres"] = True
        else:
            return dict.fromkeys(FLAGS, True)
    # Only PRs limited to application stylesheets can skip image validation.
    # A main push still validates what will be packaged.
    if event == "pull_request" and all(
        path.startswith("frontend/app/") and path.endswith(".css") for path in paths
    ):
        selected["frontend_image"] = False
    return selected


def changed_paths(event: str, base: str, head: str) -> list[str] | None:
    if event not in {"pull_request", "push"}:
        return None
    if not all(re.fullmatch(r"[0-9a-f]{40}", value) for value in (base, head)):
        return None
    if base == "0" * 40:
        return None
    try:
        if event == "pull_request":
            # Compare the PR head with its merge base, even when checkout fetched
            # GitHub's synthetic merge commit. Unrelated base-branch edits do not
            # become PR changes.
            base = subprocess.run(
                ["git", "merge-base", base, head], check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ).stdout.strip()
        result = subprocess.run(
            ["git", "diff", "--name-only", "-z", "--no-renames", base, head, "--"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        # No rename detection: both old and new paths participate in selection.
        return [path for path in result.stdout.decode("utf-8").split("\0") if path]
    except (OSError, UnicodeError, subprocess.CalledProcessError):
        return None


def main() -> None:
    event = os.environ.get("EVENT_NAME", "")
    paths = changed_paths(
        event,
        os.environ.get("BASE_SHA", ""),
        os.environ.get("HEAD_SHA", ""),
    )
    selected = select(paths, event=event)
    if paths is None:
        print("No reliable comparison or a manual run: selecting all checks.")
    else:
        print(f"Compared {len(paths)} changed paths.")
    output = "".join(f"{name}={str(value).lower()}\n" for name, value in selected.items())
    print(output, end="")
    if destination := os.environ.get("GITHUB_OUTPUT"):
        with Path(destination).open("a", encoding="utf-8") as stream:
            stream.write(output)


if __name__ == "__main__":
    main()

