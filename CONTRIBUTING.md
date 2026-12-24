# Contributing to VardrMap

Thanks for your interest in VardrMap. A few things to know before you open a pull request.

## Local pre-merge checks

Run these commands from a development checkout of the proposed changes. Use
Python 3.12 and Node.js 20 or 24, matching the CI versions. Repeat dependency
installation when the Python requirements or the npm lockfile change.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt
npm.cmd ci --prefix frontend
.\.venv\Scripts\python.exe scripts/premerge.py
```

**Ubuntu**

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt
npm ci --prefix frontend
.venv/bin/python scripts/premerge.py
```

Pass `backend` or `frontend` to select one part. The backend checks cover
assets, clients, findings, reports, scope imports, text round trips, and the
Alembic migration head. Tests use a temporary SQLite database. The frontend
checks run lint, typecheck, Jest, and a production build with fixture values.
The build downloads its configured Google fonts when they are uncached.
The CI change-selection tests run in either mode. Review the [CI workflow](.github/workflows/ci.yml)
for additional checks, including PostgreSQL, browser, dependency audits, and
the CI Node.js matrix.

When the repository and its companion repositories are private, the
default-branch integration job needs the `VARDR_COMPONENTS_READ_TOKEN` Actions
secret. Give it Contents read access to `VardrSec/VardrRunner` and
`VardrSec/VardrGate`. Both checkouts use pinned revisions.

## License and the Developer Certificate of Origin

VardrMap is licensed under the **GNU Affero General Public License v3.0** (see [`LICENSE`](LICENSE)). Contributions are accepted under that same license.

We use the **Developer Certificate of Origin** ([`DCO.txt`](DCO.txt)) rather than a signed CLA. Every commit must be signed off, certifying that you wrote the change (or otherwise have the right to submit it under the AGPL) and that you agree it may be redistributed under this project's license, including by the maintainer under separate commercial terms.

Sign off with the `-s` flag:

```
git commit -s -m "Your message"
```

This appends a line to your commit message:

```
Signed-off-by: Your Name <your.email@example.com>
```

The name and email must match the commit author. Pull requests whose commits are not signed off cannot be merged.

> **Why sign-off matters here:** VardrMap is offered under the AGPL *and* may be offered by the copyright holder under a separate commercial license. Your sign-off is what keeps that dual-licensing possible — it confirms your contribution can be distributed under both.
