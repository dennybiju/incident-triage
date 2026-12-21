"""Human approval. The program never carries out an action: it records approved ones as SIMULATED."""
from .knowledge import CONSEQUENTIAL


def execute_actions(proposals, decisions, approved_by):
    """Return the records of approved actions. Refuses anything not explicitly approved by a named person."""
    done = []
    for p in proposals:
        if decisions.get(p["id"]) != "approved":
            continue
        if not approved_by:
            raise PermissionError("an approval needs the name of the person who approved it")
        if p["action"] not in CONSEQUENTIAL:
            raise ValueError(f"unknown action {p['action']!r}")
        done.append({"proposal_id": p["id"], "action": p["action"], "target": p["target"],
                     "approved_by": approved_by, "simulated": True})
    return done


class ScriptedApprover:
    """For tests and the evaluation: approve 'all', 'none', or only proposals whose action is in a set."""

    def __init__(self, mode="none", name="test-analyst", actions=None):
        self.mode, self.name, self.actions = mode, name, set(actions or [])

    def __call__(self, payload):
        def ok(p):
            return self.mode == "all" or (self.mode == "only" and p["action"] in self.actions)
        return {"approved_by": self.name, "decisions": {p["id"]: ok(p) for p in payload["proposals"]}}


class CliApprover:
    """Ask a person at the terminal about each proposal."""

    def __init__(self, ask=input, say=print):
        self.ask, self.say = ask, say

    def __call__(self, payload):
        self.say("\nProposed actions need your decision. Nothing is executed by this program.")
        name = self.ask("Your name (needed to approve anything): ").strip()
        decisions = {}
        for p in payload["proposals"]:
            reply = self.ask(f"  {p['id']}: {p['action']} {p['target']} ({p['reason']}). Approve? [y/N] ").strip().lower()
            decisions[p["id"]] = reply == "y" and bool(name)
        return {"approved_by": name, "decisions": decisions}
