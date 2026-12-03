import json, os, sys
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit
from rich.console import Console

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / "runner"))
from vardrrunner import api, config, resources
from vardrrunner.commands.jobs import execute_pending_jobs
from vardrrunner.journal import Journal

state = root / "worker-state"
state.mkdir(exist_ok=True)
config.CONFIG_DIR = state
config.CONFIG_FILE = state / "config.json"
config.RUNS_DIR = state / "runs"
config.TOOLS_DIR = state / "tools"
config.DATA_DIR = state / "data"
config.JOURNAL_FILE = state / "journal.sqlite3"
os.environ.pop("VARDRRUNNER_DENY_TARGETS", None)
# Operator step for Runner >= 0.54, which runs a VardrGate case only after its credential
# references are approved for the engagement and each origin it contacts. Older Runners have
# no approvals and ignore this. Approvals hold names, never values.
if os.environ.get("LAB_APPROVE_ENGAGEMENT") and hasattr(config, "approve_credential"):
    for origin in json.loads(os.environ.get("LAB_APPROVE_ORIGINS", "[]")):
        for name in sorted(os.environ):
            if name.startswith("LAB_") and name.endswith("_TOKEN"):
                config.approve_credential(
                    os.environ["LAB_APPROVE_ENGAGEMENT"], origin, "env", name
                )
shim = os.environ.get("LAB_NAABU_SHIM")
if shim and os.name == "nt":
    # Windows cannot start a .cmd launcher by bare name; point Runner at it directly.
    from vardrrunner import runner

    _program = runner.program
    runner.program = lambda name: shim if name == "naabu" else _program(name)
client = api.VardrMapClient(
    os.environ["LAB_BACKEND"], os.environ["LAB_RUNNER_KEY"], retries=0
)
# This HTTP loopback fixture cannot install Runner's privileged Linux firewall.
# Model only its process admission; this does not test packet filtering.
guard = nullcontext()
if os.environ.get("NM2_MODEL_EGRESS_GUARD") == "1":
    from vardrrunner import egress_context

    origin = urlsplit(client.base)
    if (
        origin.scheme != "http"
        or origin.hostname != "127.0.0.1"
        or origin.port is None
        or config.url_origin(client.base) != client.base
    ):
        raise RuntimeError("integration worker requires an exact HTTP loopback Map origin")
    guard = patch.object(
        egress_context,
        "_binding",
        egress_context.Binding(os.getpid(), None, client.base),
    )
with guard:
    execute_pending_jobs(
        client,
        Console(),
        yes=True,
        journal_store=Journal(config.JOURNAL_FILE),
        backend_url=os.environ["LAB_BACKEND"],
        limits=resources.RunnerLimits(min_free_disk_bytes=0),
    )
