"""The LangGraph workflow: ingest -> correlate -> classify -> prioritise -> [approval] -> [execute] -> report.

The approval node pauses the graph with `interrupt`; the run continues only when a person answers.
"""
import operator
import uuid
from functools import partial
from typing import Annotated, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from . import agents
from .approval import execute_actions
from .tools import ToolBox


class State(TypedDict, total=False):
    raw_lines: list
    alerts: list
    parse_errors: list
    incidents: list
    proposals: list
    decisions: dict
    approved_by: str
    approval_done: bool
    executed: list
    report: str
    status: str
    trace: Annotated[list, operator.add]
    transitions: Annotated[list, operator.add]
    warnings: Annotated[list, operator.add]


def approval_node(state):
    answer = interrupt({"proposals": state["proposals"],
                        "incidents": [{"id": i["id"], "category": i["category"], "priority": i["priority"]}
                                      for i in state["incidents"]]})
    answer = answer if isinstance(answer, dict) else {}
    given = answer.get("decisions")
    given = given if isinstance(given, dict) else {}
    known = {p["id"] for p in state["proposals"]}
    warns = [f"decision for unknown proposal {k} ignored" for k in given if k not in known]
    name = answer.get("approved_by")
    name = name.strip() if isinstance(name, str) else ""
    decisions = {p["id"]: "approved" if given.get(p["id"]) is True and name else "denied" for p in state["proposals"]}
    if any(given.get(k) is True for k in known) and not name:
        warns.append("approvals ignored: no approver name was given")
    return {"decisions": decisions, "approved_by": name, "approval_done": True, "warnings": warns,
            **agents.step(state, "approval")}


def execute_node(state):
    done = execute_actions(state["proposals"], state["decisions"], state.get("approved_by", ""))
    return {"executed": done, **agents.step(state, "execute")}


def no_alerts_node(state):
    return {"status": "no_valid_alerts", "warnings": ["no valid alerts were found, nothing to triage"],
            **agents.step(state, "no_alerts")}


def build_graph(box=None, narrator=None):
    box = box or ToolBox()
    g = StateGraph(State)
    g.add_node("ingest", partial(agents.log_analysis_ingest, box=box))
    g.add_node("correlate", partial(agents.log_analysis_correlate, box=box))
    g.add_node("classify", partial(agents.classification_agent, box=box))
    g.add_node("prioritise", partial(agents.prioritisation_agent, box=box))
    g.add_node("approval", approval_node)
    g.add_node("execute", execute_node)
    g.add_node("no_alerts", no_alerts_node)
    g.add_node("report", partial(agents.report_agent, box=box, llm=narrator))
    g.add_edge(START, "ingest")
    g.add_conditional_edges("ingest", lambda s: "correlate" if s["alerts"] else "no_alerts",
                            {"correlate": "correlate", "no_alerts": "no_alerts"})
    g.add_edge("no_alerts", END)
    g.add_edge("correlate", "classify")
    g.add_edge("classify", "prioritise")
    g.add_conditional_edges("prioritise", lambda s: "approval" if s["proposals"] else "report",
                            {"approval": "approval", "report": "report"})
    g.add_edge("approval", "execute")
    g.add_edge("execute", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=MemorySaver())


class Triage:
    """Start a run, see whether it is waiting for a person, and resume it."""

    def __init__(self, box=None, narrator=None):
        self.graph = build_graph(box, narrator)

    def start(self, raw_lines):
        thread = str(uuid.uuid4())
        cfg = {"configurable": {"thread_id": thread}}
        self.graph.invoke({"raw_lines": list(raw_lines), "status": "running"}, cfg)
        return thread

    def pending(self, thread):
        snap = self.graph.get_state({"configurable": {"thread_id": thread}})
        for task in snap.tasks:
            for itr in task.interrupts:
                return itr.value
        return None

    def resume(self, thread, answer):
        self.graph.invoke(Command(resume=answer), {"configurable": {"thread_id": thread}})

    def state(self, thread):
        return self.graph.get_state({"configurable": {"thread_id": thread}}).values

    def run(self, raw_lines, approver):
        """Run to the end, asking `approver(payload)` when the graph pauses."""
        thread = self.start(raw_lines)
        payload = self.pending(thread)
        if payload is not None:
            answer = approver(payload)
            # an empty or missing answer must still resume the run, as a denial (resume=None would not resume)
            self.resume(thread, answer if isinstance(answer, dict) and answer else {"approved_by": "", "decisions": {}})
        return self.state(thread)
