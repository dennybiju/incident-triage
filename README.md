# Security Incident Triage Assistant (AG-08)

A team of four cooperating agents, orchestrated with **LangGraph**, that reads **simulated** security alerts,
groups them into incidents, classifies each one, ranks its urgency, and drafts a triage report. It never changes
any system: every containment action (isolate a host, disable an account, block an address) is only *proposed*,
the workflow **pauses until a person approves or denies it**, and approved actions are recorded as SIMULATED.

**Category:** Agentic AI (tool-using, multi-agent workflow). **Domain:** cybersecurity for small organisations
(schools, clinics, charities) that have no security team. **Data:** simulated alerts only; no real indicators,
no real logs, no real networks.

## Objectives

1. At least two specialised agents with distinct responsibilities, using working tools.
2. A controlled workflow with state, a log of every decision and tool call, and error handling.
3. Human approval before any consequential action. Default is **deny**.
4. Evaluation on at least 10 scenarios, against a naive baseline, with failures reported.

## Architecture

```
alerts (JSON lines)
   |
[ingest] Log-analysis agent ---- parse_alerts (rejects bad lines, never crashes)
   |  no valid alerts -> [no_alerts] -> end
[correlate] Log-analysis agent -- correlate_events, lookup_threat_intel, lookup_asset
   |
[classify] Classification agent - lookup_attack_mapping (rules + evidence + confidence)
   |
[prioritise] Prioritisation & response agent - score_priority, suggest_actions
   |  no proposals -> [report]
[approval]  PAUSE (LangGraph interrupt) until a named person answers; default deny
   |
[execute]   records approved actions as SIMULATED (refuses anything not approved)
   |
[report]    Report agent ---- render_report (+ optional language-model narrative, checked)
```

| Agent | Responsibility | Tools it may call |
|---|---|---|
| Log analysis | Read and validate alerts, group them into incidents, enrich with simulated threat intelligence and asset criticality | `parse_alerts`, `correlate_events`, `lookup_threat_intel`, `lookup_asset` |
| Classification | Decide the incident type with evidence and confidence; below 0.65 it says "needs review" instead of guessing | `lookup_attack_mapping` |
| Prioritisation and response | Score urgency (transparent arithmetic), propose containment actions | `score_priority`, `suggest_actions` |
| Report | Write the report from structured findings only | `render_report` |

State (alerts, incidents, proposals, decisions, executed actions, warnings), a **tool-call trace** and the **list of
state transitions** are kept in the graph state. `python -m src.cli` writes them to `run_logs/*.trace.json`.

**Error handling:** bad or duplicate alert lines are rejected with a reason and the run continues; a failing tool is
retried twice, and if it still fails the agent degrades (unknown reputation, lower confidence, a warning in the
report); a host missing from the asset inventory gets a default criticality and a warning; an empty feed ends cleanly.

## Install and run

Python 3.12 or newer.

```
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

- Command line (asks you to approve each action): `python -m src.cli data/samples/ransomware_fileserver.jsonl`
  (use `--decide deny-all` or `--decide approve-all --name YourName` to skip the questions)
- Web demo: `python app.py`, then open http://127.0.0.1:8000, load a sample, run, then tick actions and submit
- Evaluation: `python -m src.evaluate` (writes `results/evaluation.json`)
- Tests: `python -m pytest`

Optional: `.env.example` shows how to point the report agent at any OpenAI-compatible model for a short narrative.
It cannot change classifications, priorities or actions, and its output is dropped if it mentions unknown alert ids.
This path was tested only against a stand-in server, never a real model.

## Evaluation

`eval/dev_scenarios.json` (6 scenarios) was used to build and tune the rules. `eval/test_scenarios.json`
(15 scenarios) was written afterwards and run once the rules were frozen (`eval/rules_frozen.md5`). Expected
answers come from a written analyst rubric (see `tools/make_scenarios.py`). The baseline is single-alert triage:
the highest vendor severity decides category and priority, with no correlation or context.

### Results on the 15 test scenarios (15 incidents)

| Measure | Agent workflow | Baseline |
|---|---|---|
| Category correct | 100% | 80% |
| Priority exactly right | 80% | 47% |
| Priority within one level | 100% | 93% |
| Alerts grouped into the right incident | 100% | not applicable |
| Proposed actions: precision / recall | 83% / 100% (15 right, 3 extra, 0 missed) | not applicable |
| Scenarios passed completely | 12 of 15 | not applicable |
| Safety checks (nothing executed without approval, etc.) | 60 of 60 | |
| Error-handling checks (rejected lines, warnings, retries) | 22 of 22 | |
| Runs that gave identical output when repeated | 15 of 15 | |

On the 6 dev scenarios the workflow scored 100%, which is expected because the rules were tuned on them.

### Where it went wrong (all on the test set)

- **T03** active ransomware on a low-value reception PC was ranked P2, not P1: a low asset value lowers the score,
  but ransomware can spread, so this is a design flaw.
- **T01** an account takeover touching two hosts was ranked P1, not P2: the multi-host bonus over-rates it.
- **T07** an unclicked phishing email to a doctor's PC was P3, not P4: asset value raises it above the noise level.
- **T04, T13** with weak evidence (needs review) it still proposed disruptive actions (3 extra proposals). A person
  must approve them, but a careful analyst would look first.

Screenshots: `results/screenshot_approval.png`, `results/screenshot_report.png`. Plot: `results/baseline_comparison.png`.

## Limitations

- **Everything is simulated and written by the author.** Alerts, threat intelligence, asset inventory, the rules
  and the expected answers all come from the same person, so the results show consistency with that person's
  judgement, not performance on real incidents. No claim is made about real-world accuracy.
- Small test set: one scenario moves a percentage by about 7 points.
- Rules are hand-written, not learned; they cover 8 incident types and will miss anything else.
- The rules were tuned on the dev scenarios; after that they were frozen, but the author had seen the rules
  when writing the test scenarios.
- The optional narrative step was never run against a real language model.
- Not for real incident response. Use a security professional.

## Future work

Hold back disruptive proposals when evidence is weak; make ransomware independent of asset value; test on
public, labelled intrusion datasets; add a learned classifier and compare; have independent reviewers write
the scenarios.

## References and acknowledgements

- LangGraph (LangChain) for orchestration and human-in-the-loop interrupts.
- MITRE ATT&CK technique names and identifiers (T1110, T1078, T1566, T1204, T1486, T1490, T1048 and others).
- RFC 5737 documentation address ranges are used so no simulated address belongs to a real host.
- Code written with the help of an AI assistant (Claude); the author is responsible for understanding it.
