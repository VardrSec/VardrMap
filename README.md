# VardrMap

A platform for authorized security assessments. Organize engagements, record
scope and written authorization, review API cases, coordinate explicitly approved
work, inspect evidence and produce findings and reports.

Map is the research and coordination interface, not the scanning engine.
[VardrRunner](https://github.com/VardrSec/VardrRunner) executes tools locally and
[VardrGate](https://github.com/VardrSec/VardrGate) evaluates declared API
access-control expectations.

## Get started

For the source-built local platform, follow the [VardrSec installation guide](https://github.com/VardrSec/VardrSec/blob/main/docs/installation.md).
This is the **Full** path. It supplies the compatible components, PostgreSQL, local HTTPS, account bootstrap
and lifecycle commands. Starting services does not start scans. Source-built
compatibility does not mean that a Community release has been published.

Full runs Map in Linux containers on tested Windows 11 hosts with Docker Desktop
and Ubuntu 24.04 amd64 hosts. See the distribution's
[platform requirements and limits](https://github.com/VardrSec/VardrSec/blob/main/docs/platforms.md).
Native backend/frontend execution is separate from this containerized installation.
The distribution selects its own component revisions; this repository's latest
`main` may be newer than the installed Map revision.

To organize a HackerOne program in Full, sign in, create your first **Bug Bounty**
engagement, and preview the program’s CSV in **Scope**. You can do this directly
in the dashboard. Full includes VardrRunner and enrolls installation contact
during setup. Settings shows the last confirmed contact. Execution requires
separate authorization.

For a CLI-only installation without Map or PostgreSQL, follow the distribution’s
[Mapless workflow](https://github.com/VardrSec/VardrSec/blob/main/docs/mapless.md).
Full and Mapless have separate state and identities; choosing Mapless is not a
migration of a Full installation.

## Capabilities

- Engagements for penetration testing, bug bounty, red-team and internal work;
  clients, written authorization, testing windows, scope and organization access.
- Asset relationships, recon imports, reviewed API Surface operations and selected
  Burp exchanges. Passive collection remains off.
- Reviewed multi-identity Gate cases, operation/identity/boundary coverage and
  evidence-backed drafts. Credentials are references resolved locally by Runner.
- Explicit jobs and pipelines, status and events, platform diagnostics and
  operator-reviewed AI queue proposals. A pending proposal creates no execution right.
- Findings, retests, redacted evidence, reports and immutable client-deliverable
  revisions. Historical or missing provenance is reported as unknown.

A completed job is not a conclusive assessment; a conclusive assessment does not
prove an API secure. Unsupported and inconclusive cases remain distinct.

<a id="scope-is-advisory"></a>

## Authorization and execution

Map queue and claim enforce stop-work, recorded testing windows and configured
target scope. Legacy engagement and authorization status remain advisory. Scope
checks apply when scope rules exist; these checks do not govern tools invoked
directly outside Map. The legacy policy check alone cannot terminate a local
process that is already running.

The supported controlled managed path separately enforces signed authorization,
issuer/origin/job binding, credential grants, expiry and execution budgets.
Managed Full setup and per-job approval are explicit. Existing manual commands
are not silently converted into that mode. Follow the distribution's
[managed setup guide](https://github.com/VardrSec/VardrSec/blob/main/docs/local-managed-setup.md).

Active cancellation depends on the controlled Runner and its documented bounds.
Remote stop is not instantaneous during disconnection, and execution across host
suspend/resume has not been verified. Preserve uncertain results and reconcile
the original run; never replay unknown execution to clear a status.

When upgrading to claim-bound job result uploads, deploy a Runner version that
passes `upload_token` first. Drain or cancel all in-flight legacy jobs before
deploying Map and applying migration `0042jobuploadclaim`: existing running
jobs have no claim token and cannot upload or finish after enforcement. Do not
resume an uncertain run by claiming it again; reconcile it with the operator.

## Security boundaries

Configured local sessions, browser JWTs and personal API keys share ownership and
organization checks. Inaccessible objects return 404; viewers cannot write.
Local sessions use Argon2id passwords, secure HTTP-only cookies, server-side
revocation, Origin checks and CSRF protection on cookie-authenticated writes.
JWTs require signature, audience, issuer and expiry validation. API keys are
stored as hashes rather than plaintext.

Evidence is redacted on write. Do not submit real credentials in test cases,
reports, issue discussions or AI prompts. Target responses and imported output
are untrusted data. AI tools do not have authority to approve their own work,
change scope or bypass the operator's permissions.

Notifications require validated HTTPS destinations, address checks and disabled
redirects. Read the [security model](docs/security-model.md) and
[local authentication guide](docs/local-authentication.md) for details and limits.
No security control here is a promise of immunity to every attack.

## Documentation

[API reference](docs/api.md) · [Local authentication](docs/local-authentication.md) ·
[API playbooks](docs/api-playbooks.md) · [Domain model](docs/domain-model.md) ·
[Security model](docs/security-model.md) ·
[Changelog](CHANGELOG.md)

## License

Copyright (C) 2026 Jorge Aquino. VardrMap uses the
[GNU Affero General Public License v3.0](LICENSE). Each independently distributed
component retains its own license. See the license for modification, redistribution
and network-source requirements. Contact the author about separate commercial
terms. VardrRunner is distributed separately under MIT.
