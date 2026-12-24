"""Run the portable VardrMap pre-merge checks."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile


ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"


def run(command, *, cwd=ROOT, env=None):
    print(f"[{cwd.name}] {' '.join(command)}", flush=True)
    subprocess.run(command, check=True, cwd=cwd, env=env)


def check_backend():
    with NamedTemporaryFile(
        prefix="vardrmap_test_premerge_", suffix=".db", dir=BACKEND, delete=False,
    ) as file:
        database = Path(file.name)
    url = f"sqlite:///{database.name}"
    env = dict(os.environ, TEST_DATABASE_URL=url, DATABASE_URL=url, SENTRY_DSN="")
    try:
        run([
            sys.executable, "-m", "pytest", "-q",
            "tests/test_assets.py", "tests/test_clients.py", "tests/test_findings.py",
            "tests/test_reports.py", "tests/test_scope_import.py", "tests/test_text_roundtrip.py",
        ], cwd=BACKEND, env=env)
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "heads"],
            check=True, cwd=BACKEND, env=env, text=True, stdout=subprocess.PIPE,
        )
        print(result.stdout, end="")
        if len(result.stdout.strip().splitlines()) != 1:
            raise SystemExit("Expected one Alembic migration head.")
    finally:
        database.unlink()


def check_frontend():
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not npm:
        raise SystemExit("Install Node.js and npm before running frontend checks.")
    if not (FRONTEND / "node_modules").is_dir():
        raise SystemExit("Run npm ci in frontend before running frontend checks.")

    env = dict(
        os.environ,
        AUTH_URL="http://localhost:3000",
        AUTH_SECRET="ci-placeholder-secret-not-used-in-prod",
        AUTH_GITHUB_ID="ci-placeholder",
        AUTH_GITHUB_SECRET="ci-placeholder",
        BACKEND_JWT_SECRET="ci-placeholder-secret-not-used-in-prod",
        NEXT_PUBLIC_API_URL="http://localhost:8000",
        NEXT_TELEMETRY_DISABLED="1",
    )
    run([npm, "run", "lint"], cwd=FRONTEND, env=env)
    run([npm, "run", "typecheck"], cwd=FRONTEND, env=env)
    run([npm, "test", "--", "--runInBand"], cwd=FRONTEND, env=env)
    run([npm, "run", "build"], cwd=FRONTEND, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", nargs="?", default="all", choices=("all", "backend", "frontend"))
    args = parser.parse_args()
    try:
        run([sys.executable, ".github/scripts/test_select_workflows.py"])
        if args.part in ("all", "backend"):
            check_backend()
        if args.part in ("all", "frontend"):
            check_frontend()
    except subprocess.CalledProcessError as exc:
        return exc.returncode
    print("Selected local checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
