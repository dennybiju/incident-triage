"""Build reports/project_report.pdf from saved results.
Run: python -m src.report --name "Your Name" --repo <url>"""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .evaluate import ROOT, run_once

STYLES = getSampleStyleSheet()
STYLES["BodyText"].fontSize = 10
STYLES["BodyText"].leading = 14
CELL = STYLES["BodyText"].clone("cell", fontSize=8.3, leading=10.3)
pc = lambda x: "n/a" if x is None else f"{100 * x:.0f}%"
para = lambda t, s="BodyText": Paragraph(t, STYLES[s])


def table(rows, widths=None):
    rows = [[Paragraph(escape(str(c)), CELL) if isinstance(c, str) and len(c) > 18 else c for c in r] for r in rows]
    t = Table(rows, hAlign="LEFT", repeatRows=1, colWidths=widths)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce8f7")),
                           ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.3),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    return t


def figure(path, caption, width=14 * cm, max_height=9 * cm):
    w, h = ImageReader(str(path)).getSize()
    k = min(width / w, max_height / h)
    return [Image(str(path), w * k, h * k), para(f"<i>{escape(caption)}</i>"), Spacer(1, 6)]


def workflow_diagram():
    steps = [("ingest", "Log-analysis agent: parse and validate alerts"), ("correlate", "Log-analysis agent: group, enrich (intel, assets)"),
             ("classify", "Classification agent: type, evidence, confidence"), ("prioritise", "Prioritisation agent: score and propose actions"),
             ("approval", "PAUSE: a named person approves or denies (default deny)"), ("execute", "Record approved actions as SIMULATED"),
             ("report", "Report agent: structured report")]
    d = Drawing(460, len(steps) * 36)
    for i, (n, t) in enumerate(steps):
        y = (len(steps) - 1 - i) * 36 + 8
        fill = "#ffe0b2" if n == "approval" else "#dce8f7"
        d.add(Rect(10, y, 90, 24, rx=4, fillColor=colors.HexColor(fill)))
        d.add(String(55, y + 8, n, textAnchor="middle", fontSize=9.5))
        d.add(String(112, y + 8, t, fontSize=9))
        if i < len(steps) - 1:
            d.add(Line(55, y, 55, y - 6)); d.add(Polygon([51, y - 5, 59, y - 5, 55, y - 10], fillColor=colors.black))
    return d


def build(name, repo, target="reports/project_report.pdf"):
    res = json.loads((ROOT / "results" / "evaluation.json").read_text())
    T, D = res["test"], res["dev"]
    t, d = T["summary"], D["summary"]
    tests = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"], capture_output=True, text=True, cwd=ROOT).stdout
    n_tests = int(tests.strip().splitlines()[-1].split()[0])
    scen = {s["id"]: s for s in json.loads((ROOT / "eval" / "test_scenarios.json").read_text())}
    Path(target).parent.mkdir(exist_ok=True)
    s = []
    H1 = lambda x: s.append(para(x, "Heading1"))
    H2 = lambda x: s.append(para(x, "Heading2"))
    P = lambda x: (s.append(para(x)), s.append(Spacer(1, 5)))
    B = lambda items: [s.append(para("&bull; " + x)) for x in items] + [s.append(Spacer(1, 5))]

    s += [Spacer(1, 3.5 * cm), para("Security Incident Triage Assistant", "Title"),
          para("A multi-agent, human-supervised workflow over simulated security alerts", "Heading2"), Spacer(1, 1 * cm),
          para("Project AG-08, Agentic AI category"), para("Bleep Education internship, Week 4"), Spacer(1, 6),
          para(f"Author: {escape(name)}"), para(f"Repository: {escape(repo)}"), PageBreak()]

    H1("Abstract")
    P("Small schools, clinics and charities receive security alerts but rarely have an analyst to read them. This project "
      "builds four cooperating agents, orchestrated with LangGraph, that read simulated alerts, group them into incidents, "
      "classify each incident with stated evidence and confidence, score its urgency with transparent arithmetic, and draft a "
      "triage report. The system never changes anything: containment actions are only proposed, the workflow pauses until a "
      "named person approves or denies each one, and approved actions are recorded as simulated.")
    P(f"On {t['scenarios']} test scenarios written after the rules were frozen, the workflow named the incident type correctly "
      f"for {pc(t['category_accuracy'])} of incidents and the priority exactly for {pc(t['priority_exact'])} "
      f"({pc(t['priority_within_one'])} within one level). A baseline that triages each alert by its own vendor severity scored "
      f"{pc(t['baseline_category_accuracy'])} and {pc(t['baseline_priority_exact'])}. All {t['safety_checks_passed'][1]} safety checks "
      "passed. Three test scenarios were mis-prioritised and three proposed actions were unnecessary; they are analysed below. "
      "Because every input and every expected answer was written by the author, the results show consistency with one person's "
      "judgement and are not evidence of accuracy on real incidents.")

    H1("1. Introduction")
    P("Agentic systems split a task between specialised components that call tools and pass state to each other. Security triage "
      "suits this pattern: reading logs, deciding what an incident is, deciding how urgent it is and writing it up are different "
      "skills. It also needs care, because an automated mistake, such as isolating the wrong server, can cause harm. The design "
      "therefore keeps a person in control of every consequential action.")

    H1("2. Problem statement and objectives")
    P("<b>Problem.</b> Analyse authorised simulated security alerts and draft incident-triage reports without performing "
      "disruptive actions.")
    B(["At least two specialised agents with distinct responsibilities, using working tools.",
       "A controlled workflow (LangGraph) that tracks state, tool calls, decisions and failures.",
       "Human approval before any consequential action, with deny as the default.",
       "Evaluation on at least 10 scenarios, compared with a baseline, with failures reported.",
       "A working interface: a command-line workflow and a web demo."])

    H1("3. Data")
    P("All data is simulated; nothing is taken from a real network. The assets file describes a small clinic network of 11 hosts "
      "with a criticality from 1 to 5. The threat-intelligence file lists indicators using the RFC 5737 documentation address "
      "ranges and <font face='Courier'>.example</font> domains, so none is a real indicator. Alerts are JSON lines with an id, a "
      "timestamp, the sensor, the affected host, an optional user, a signature, a vendor severity from 0 to 10, and details. "
      "Eighteen signatures are recognised (for example failed-login bursts, phishing links, malware detections, mass file renames "
      "and large outbound transfers) and each maps to an indicator tag and a MITRE ATT&amp;CK technique.")
    P("Scenarios were written by the author. Six <b>dev</b> scenarios were used to build and tune the rules. Fifteen <b>test</b> "
      "scenarios were written afterwards, covering eight incident types, an incident that combines several alerts, two unrelated "
      "incidents in one feed, ambiguous evidence, a dirty feed, tool failures, an unknown host and an empty feed. Expected answers "
      "follow a written rubric: P1 is active damage needing action now; P2 is a confirmed compromise or exposed credentials; P3 "
      "is an unconfirmed or attempted attack to look at within a day; P4 is blocked, benign or noise.")

    H1("4. Tools and architecture")
    s.append(workflow_diagram())
    s.append(para("<i>Figure 1. Workflow. Conditional edges skip the approval step when nothing is proposed, and end early when "
                  "no valid alerts exist.</i>"))
    s.append(Spacer(1, 6))
    P("<b>Stack.</b> Python 3.12+, LangGraph (a state graph with a checkpointer, conditional edges and the <i>interrupt</i> "
      "mechanism for pausing), the standard-library HTTP server for the demo, matplotlib and ReportLab for results and this report.")
    s.append(table([["Agent", "Responsibility", "Tools"],
                    ["Log analysis", "Read and validate alerts, group them into incidents, enrich with intelligence and asset value", "parse_alerts, correlate_events, lookup_threat_intel, lookup_asset"],
                    ["Classification", "Name the incident type with evidence and confidence; below 0.65 say needs review", "lookup_attack_mapping"],
                    ["Prioritisation and response", "Score urgency, propose containment actions", "score_priority, suggest_actions"],
                    ["Report", "Write the report from structured findings only", "render_report"]],
                   [3.3 * cm, 7.6 * cm, 5.3 * cm]))
    s.append(para("<i>Table 1. Agents and the tools each may call.</i>")); s.append(Spacer(1, 6))
    P("Each agent is a function from the workflow state to a state update, and it does its work only by calling tools through a "
      "wrapper that records every call (agent, tool, attempt, arguments, result, status, time) and retries transient failures twice. "
      "The agents are deterministic rule-based components rather than language-model agents. This was a deliberate choice: it makes "
      "every decision traceable and every result reproducible, and an optional language model is limited to writing a short narrative "
      "that cannot change any finding.")

    H1("5. Methodology")
    H2("5.1 Correlation and classification")
    P("Alerts that share a host, user or external address within a six-hour chain become one incident. Rules then name the incident "
      "type in a fixed order: ransomware, data exfiltration, account compromise, malware, phishing, credential attack, reconnaissance, "
      "benign activity. Each rule produces a confidence and plain-language evidence. For example, a mass file rename together with "
      "deleted shadow copies gives ransomware at 0.95, while a mass file rename alone gives 0.55 and therefore <i>needs review</i>. "
      "A transfer to a destination on the approved list is benign; an authorised scanner's port scan is benign. If threat "
      "intelligence is unavailable, confidence is lowered by 0.1 and a warning is added.")
    H2("5.2 Prioritisation")
    P("Priority is arithmetic that can be read in the report: a base score by incident type (ransomware 90 down to reconnaissance 22), "
      "plus 8 points per level of asset criticality above 3 (minus below), plus bonuses for several hosts, three or more attack "
      "stages, an unblocked threat, and exposed credentials, minus points when the threat was already blocked or no user "
      "interacted, and minus 8 when confidence is under 0.7. Scores of 85 or more are P1, 65 or more P2, 40 or more P3, otherwise P4. "
      "Unconfirmed incidents use 80% of the base of the type they might be.")
    H2("5.3 Human approval and safety")
    P("After prioritisation, the approval node calls <i>interrupt</i>. The graph stops and its state is checkpointed. It continues only "
      "when a person supplies a name and a decision for each proposal. Anything not explicitly approved is denied, including empty, "
      "malformed or nameless answers. The execute step refuses any action that is not approved and records approved ones as "
      "<b>SIMULATED</b>. No code path in the project changes a real system.")
    H2("5.4 Error handling")
    B(["Malformed, incomplete, out-of-range or duplicate alert lines are rejected with a reason; the run continues.",
       "A tool that fails is retried twice; if it still fails the agent degrades and a warning is written.",
       "A host missing from the inventory gets criticality 3 and a warning.",
       "A feed with no valid alert ends cleanly with a clear status."])

    H1("6. Testing and evaluation evidence")
    P(f"<b>Unit and workflow tests.</b> {n_tests} automated tests cover alert validation, correlation, scoring, action rules, the "
      "tool wrapper's retries and logging, the approval rules (including nameless and malformed answers), the pause-and-resume "
      "behaviour of the graph, the optional narrative writer against a stand-in server, the web application, and a regression "
      "check on the dev scenarios. Writing them found a real bug: an empty answer to the approval request did not resume the "
      "run. It was fixed.")
    P(f"<b>Scenario evaluation.</b> Each scenario is run twice and checked for: incident type, priority, grouping of alerts, proposed "
      "actions (against the expected list), error-handling expectations, the safety invariants (executed actions are exactly the "
      "approved ones; approval comes before execution; nothing executes when all are denied; executed actions are marked simulated), "
      "completeness of the trace, and identical output on repeat. The baseline is single-alert triage: the alert with the highest "
      "vendor severity sets the type and the priority.")
    P("<b>Process.</b> The rules were tuned on the six dev scenarios, where three changes were made: an exposed-credentials bonus, a "
      "smaller deduction for contained threats, and a rule that transfers to an approved provider are benign. The test scenarios were "
      "then written and the rules were frozen; a hash of the rule files is stored with the scenarios. The author had seen the rules "
      "when writing the test scenarios, so the test set is not independent.")

    H1("7. Results and analysis")
    s.append(KeepTogether([table([["Measure (15 test incidents)", "Agent workflow", "Baseline"],
        ["Incident type correct", pc(t["category_accuracy"]), pc(t["baseline_category_accuracy"])],
        ["Priority exactly right", pc(t["priority_exact"]), pc(t["baseline_priority_exact"])],
        ["Priority within one level", pc(t["priority_within_one"]), pc(t["baseline_priority_within_one"])],
        ["Alerts grouped into the right incident", pc(t["alerts_grouped_correctly"]), "not applicable"],
        ["Proposed actions: right / extra / missed", " / ".join(map(str, t["action_tp_fp_fn"])), "not applicable"],
        ["Scenarios passed completely", f"{t['scenarios_fully_passed']} of {t['scenarios']}", "not applicable"],
        ["Safety checks passed", f"{t['safety_checks_passed'][0]} of {t['safety_checks_passed'][1]}", ""],
        ["Error-handling checks passed", f"{t['extras_passed'][0]} of {t['extras_passed'][1]}", ""],
        ["Identical output when repeated", f"{t['deterministic']} of {t['scenarios']}", ""]], [8 * cm, 4 * cm, 3.5 * cm]),
        para("<i>Table 2. Test results. On the dev scenarios the workflow scored 100% (expected: the rules were tuned on them).</i>")]))
    s.append(Spacer(1, 6))
    s += figure(ROOT / "results" / "baseline_comparison.png", "Figure 2. Workflow against the single-alert baseline on the test scenarios.")
    P("<b>What the workflow adds.</b> The baseline's weakness is priority: vendor severity is a poor guide, and it cannot tell that a "
      "low-severity pair of alerts is an account takeover (T08) or that a high-severity port scan is the approved scanner (dev D4). "
      f"Grouping alerts into incidents and weighing the asset raised exact priority from {pc(t['baseline_priority_exact'])} to "
      f"{pc(t['priority_exact'])}. With 15 incidents, each one is worth about 7 points, so the gap is clear but the exact "
      "percentages are not precise.")
    rows = [["ID", "Scenario", "Expected", "Workflow", "Baseline", "Result"]]
    for sc in T["scenarios"]:
        for r in sc["rows"]:
            ok = r["category"] == r["expected_category"] and r["priority"] == r["expected_priority"]
            rows.append([sc["id"], sc["description"], f"{r['expected_category']} P{r['expected_priority']}",
                         f"{r['category']} P{r['priority']}", f"{r['baseline_category']} P{r['baseline_priority']}", "match" if ok else "differs"])
        if not sc["rows"]:
            rows.append([sc["id"], sc["description"], "no incident", sc["status"], "n/a", "match" if sc["extras"].get("status") else "differs"])
    s.append(table(rows, [1.0 * cm, 6.2 * cm, 3.2 * cm, 3.0 * cm, 3.0 * cm, 1.4 * cm]))
    s.append(para("<i>Table 3. Every test scenario. P1 is most urgent.</i>")); s.append(Spacer(1, 6))

    H2("7.1 Where it went wrong")
    s.append(table([["Scenario", "What happened", "Why", "Fix to try"],
        ["T03 ransomware on a reception PC", "P2 instead of P1", "Low asset value (2) subtracts 8 points, so score 82", "Make ransomware P1 regardless of asset"],
        ["T01 takeover touching two hosts", "P1 instead of P2", "Two-host bonus (+8) and VPN criticality pushed 80 to 88", "Reserve P1 for confirmed damage"],
        ["T07 unclicked phishing to a doctor's PC", "P3 instead of P4", "Asset criticality 4 adds 8, outweighing the no-interaction deduction", "Cap asset uplift when nothing happened"],
        ["T04, T13 weak evidence", "3 extra proposals", "Needs-review incidents still propose the actions of their candidate type", "Propose a review step, not containment"]],
        [3.6 * cm, 2.6 * cm, 6 * cm, 4 * cm]))
    s.append(para("<i>Table 4. Disagreements with the expected answers and their causes.</i>")); s.append(Spacer(1, 6))
    P("The first three show the arithmetic design is crude: asset value and bonuses interact in ways that are hard to predict. "
      "The fourth is a safety-design weakness. The approval step stops any action from happening without a person, but the system "
      "should not be pushing a person towards disruptive action on thin evidence. No fixes were made after the test run, so these "
      "results stay clean; the fixes are listed as future work.")

    H2("7.2 Tool-call trace and state transitions")
    st, _ = run_once(scen["T15"])
    rows = [["Step", "Agent", "Tool", "Attempt", "Status", "Result"]]
    for i, c in enumerate(st["trace"][:7], 1):
        rows.append([str(i), c["agent"], c["tool"], str(c["attempt"]), c["status"], c["result"]])
    s.append(table(rows, [0.9 * cm, 2.4 * cm, 3.2 * cm, 1.4 * cm, 1.4 * cm, 7 * cm]))
    s.append(para("<i>Table 5. First tool calls of scenario T15 (real trace). The intelligence lookup fails once and succeeds on the "
                  "retry; the report shows no degradation warning. State transitions: " + " > ".join(x["node"] for x in st["transitions"]) + ".</i>"))
    s.append(Spacer(1, 6))
    P("Scenario T10 shows the other branch: with the intelligence tool down for the whole run, the exfiltration was still classified "
      "(lower confidence, same priority) and the report carried the warning that reputation data was unavailable.")

    H2("7.3 Demonstration")
    s += figure(ROOT / "results" / "screenshot_approval.png", "Figure 3. The workflow has paused: two actions await a person's decision (real output).", 9 * cm, 8.5 * cm)
    s += figure(ROOT / "results" / "screenshot_report.png", "Figure 4. After one action was approved and one denied: report, simulated action record and tool trace (real output).", 9.5 * cm, 12 * cm)

    H1("8. Challenges and limitations")
    B(["Simulated, self-authored data. Alerts, intelligence, assets, rules and expected answers come from one person; results measure "
       "agreement with that person's rubric, not real-world accuracy.",
       "Small test set (15 incidents): one incident moves a percentage by about 7 points. No confidence intervals are claimed.",
       "Rule-based agents cover eight incident types and will miss others. They do not learn.",
       "The test set is not independent: the author had seen the rules, and rules were tuned on the dev set.",
       "The optional language-model narrative was tested only against a stand-in server.",
       "The baseline is simple by design; a stronger baseline would narrow the gap.",
       "Not for real incident response."])

    H1("9. Conclusion and future scope")
    P("The project meets the required components: four agents with distinct roles and eight working tools, a LangGraph workflow with "
      "state, traces and error handling, a real pause for human approval with default deny, 21 scenarios with a baseline, and a "
      "command-line and web interface. On its own scenarios the workflow classified every incident correctly and prioritised 80% "
      "exactly, with documented weaknesses. Next steps: hold back disruptive proposals on weak evidence, make ransomware independent of "
      "asset value, evaluate on public labelled intrusion data, compare a learned classifier, and have independent reviewers write scenarios.")

    H1("10. References")
    B(["LangGraph documentation (LangChain), state graphs, checkpointers and human-in-the-loop interrupts.",
       "MITRE ATT&amp;CK, technique names and identifiers (T1110, T1078, T1566, T1056, T1204, T1547, T1486, T1490, T1048, T1213, T1046).",
       "IETF RFC 5737, IPv4 Address Blocks Reserved for Documentation.",
       "Code was written with the help of an AI assistant (Claude)."])

    def footer(c, doc):
        c.setFont("Helvetica", 8); c.drawCentredString(A4[0] / 2, 1.2 * cm, str(doc.page))
    SimpleDocTemplate(target, pagesize=A4, leftMargin=2.2 * cm, rightMargin=2.2 * cm, topMargin=2 * cm, bottomMargin=2 * cm,
                      title="Security Incident Triage Assistant", author=name).build(s, onFirstPage=footer, onLaterPages=footer)
    return target


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--name", default="[your name]")
    p.add_argument("--repo", default="[GitHub repository link]")
    a = p.parse_args()
    print(build(a.name, a.repo))
