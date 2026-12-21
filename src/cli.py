"""Command-line workflow. Run: python -m src.cli data/samples/ransomware_fileserver.jsonl [--decide ask|approve-all|deny-all]"""
import argparse
import json
import sys
from pathlib import Path

from .approval import CliApprover, ScriptedApprover
from .config import load_env
from .llm import Narrator
from .tools import ToolBox
from .workflow import Triage


def main(argv=None):
    load_env()
    p = argparse.ArgumentParser()
    p.add_argument("alerts", help="JSON-lines file of simulated alerts")
    p.add_argument("--decide", choices=["ask", "approve-all", "deny-all"], default="ask")
    p.add_argument("--name", default="cli-user", help="approver name for approve-all")
    p.add_argument("--log-dir", default="run_logs")
    a = p.parse_args(argv)
    lines = Path(a.alerts).read_text().splitlines()
    approver = {"ask": CliApprover(), "approve-all": ScriptedApprover("all", a.name),
                "deny-all": ScriptedApprover("none", a.name)}[a.decide]
    state = Triage(ToolBox(), Narrator.from_env()).run(lines, approver)
    print(state.get("report", "no report"))
    out = Path(a.log_dir)
    out.mkdir(exist_ok=True)
    log = out / (Path(a.alerts).stem + ".trace.json")
    log.write_text(json.dumps({k: state.get(k) for k in ("status", "transitions", "trace", "warnings", "decisions",
                                                          "executed", "incidents")}, indent=1, default=str))
    print(f"\nFull trace written to {log}", file=sys.stderr)


if __name__ == "__main__":
    main()
