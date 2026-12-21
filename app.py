"""Web demo: python app.py, then open http://127.0.0.1:8000 (standard library server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from src.config import load_env
from src.llm import Narrator
from src.tools import ToolBox
from src.workflow import Triage

SAMPLES = Path(__file__).parent / "data" / "samples"
PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Incident triage assistant</title>
<style>:root{color-scheme:light dark;font-family:system-ui,sans-serif}body{max-width:900px;margin:0 auto;padding:16px}
.warn{background:#fff3cd;color:#333;padding:10px;border-radius:6px}textarea{width:100%;box-sizing:border-box;height:130px;font:12px monospace}
button,select,input{font-size:15px;padding:6px 10px;margin:4px 0}.card{border:1px solid #888;border-radius:6px;padding:10px;margin:10px 0}
.p1{border-left:6px solid #c62828}.p2{border-left:6px solid #ef6c00}.p3{border-left:6px solid #f9a825}.p4{border-left:6px solid #2e7d32}
table{border-collapse:collapse;font-size:12px;width:100%}td,th{border:1px solid #888;padding:2px 6px;text-align:left;vertical-align:top}
pre{white-space:pre-wrap;background:#8881;padding:8px;border-radius:6px;font-size:12px}small{opacity:.7}</style>
<h1>Security incident triage assistant</h1>
<p class="warn">Simulated alerts only. This program never changes any system: actions are proposed and, if a person
approves them, recorded as SIMULATED. Not a substitute for a security professional.</p>
<select id="sample"></select> <button id="load">Load sample alerts</button>
<textarea id="alerts" placeholder="Paste alerts, one JSON object per line"></textarea>
<button id="run">Run triage</button><div id="out"></div>
<script>
const $=id=>document.getElementById(id); let thread=null, pend=null;
const el=(t,x,c)=>{const e=document.createElement(t); if(x!==undefined)e.textContent=x; if(c)e.className=c; return e};
fetch('/samples').then(r=>r.json()).then(s=>{window.S=s; Object.keys(s).forEach(k=>{const o=el('option',k);o.value=k;$('sample').append(o)})});
$('load').onclick=()=>{$('alerts').value=(window.S[$('sample').value]||[]).join('\\n')};
async function post(url,b){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
  const j=await r.json(); if(!r.ok) throw new Error(j.error||'error'); return j}
function show(j){const o=$('out'); o.textContent=''; thread=j.thread;
  j.incidents.forEach(i=>{const c=el('div',null,'card p'+i.priority);
    c.append(el('b',i.id+': '+i.category.replace('_',' ')+' (P'+i.priority+', score '+i.score+', confidence '+i.confidence.toFixed(2)+')'));
    c.append(el('div','Hosts: '+i.hosts.join(', ')+'  |  alerts: '+i.alert_ids.join(', ')));
    c.append(el('div','Why: '+i.evidence.join('; ')));
    if(i.needs_human_review)c.append(el('div','Needs a human analyst: evidence is ambiguous.'));
    o.append(c)});
  if(j.status==='awaiting_approval'){const f=el('div',null,'card'); f.append(el('b','Approval needed (nothing runs without it)'));
    j.pending.proposals.forEach(p=>{const d=el('div'); const cb=el('input'); cb.type='checkbox'; cb.id='cb-'+p.id; d.append(cb);
      d.append(el('span',' '+p.action+' '+p.target+' ('+p.reason+')')); f.append(d)});
    const n=el('input'); n.id='who'; n.placeholder='Your name'; f.append(n); const b=el('button','Submit decisions');
    b.onclick=async()=>{const dec={}; j.pending.proposals.forEach(p=>dec[p.id]=$('cb-'+p.id).checked);
      try{show(await post('/decide',{thread:thread,approved_by:$('who').value,decisions:dec}))}catch(e){o.append(el('div','Error: '+e.message))}};
    f.append(b); o.append(f)}
  if(j.warnings.length){const w=el('div',null,'card'); w.append(el('b','Warnings')); j.warnings.forEach(x=>w.append(el('div',x))); o.append(w)}
  if(j.report&&j.status!=='awaiting_approval'){o.append(el('h3','Report')); o.append(el('pre',j.report))}
  const t=el('details'); t.append(el('summary','Workflow steps and tool calls ('+j.trace.length+' calls)'));
  const tb=el('table'); tb.append(el('tr')); ['agent','tool','attempt','status','result'].forEach(h=>tb.firstChild.append(el('th',h)));
  j.trace.forEach(c=>{const r=el('tr'); [c.agent,c.tool,c.attempt,c.status,c.result||''].forEach(x=>r.append(el('td',String(x)))); tb.append(r)});
  t.append(el('p','Steps: '+j.steps.join(' > '))); t.append(tb); o.append(t)}
$('run').onclick=async()=>{$('out').textContent='Working...'; try{show(await post('/triage',{alerts:$('alerts').value}))}catch(e){$('out').textContent='Error: '+e.message}};
</script></html>"""


def snapshot(triage, thread):
    s = triage.state(thread)
    pend = triage.pending(thread)
    return {"thread": thread, "status": "awaiting_approval" if pend else s.get("status", "running"),
            "incidents": s.get("incidents", []), "pending": pend, "warnings": s.get("warnings", []),
            "report": s.get("report"), "trace": s.get("trace", []),
            "steps": [t["node"] for t in s.get("transitions", [])], "executed": s.get("executed", [])}


def make_handler(triage, samples):
    class H(BaseHTTPRequestHandler):
        def send(self, code, body, kind="application/json"):
            data = (body if isinstance(body, str) else json.dumps(body, default=str)).encode()
            self.send_response(code); self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def do_GET(self):
            if self.path == "/": self.send(200, PAGE, "text/html")
            elif self.path == "/samples": self.send(200, samples)
            else: self.send(404, {"error": "not found"})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= 200_000:
                return self.send(400, {"error": "Send a JSON body under 200 KB."})
            try:
                body = json.loads(self.rfile.read(n))
                if self.path == "/triage":
                    lines = str(body["alerts"]).splitlines()
                    if not 0 < len(lines) <= 500:
                        raise ValueError("send between 1 and 500 alert lines")
                    return self.send(200, snapshot(triage, triage.start(lines)))
                if self.path == "/decide":
                    thread = body["thread"]
                    if triage.pending(thread) is None:
                        raise ValueError("this run is not waiting for a decision")
                    triage.resume(thread, {"approved_by": str(body.get("approved_by", "")),
                                           "decisions": {str(k): v for k, v in dict(body["decisions"]).items()}})
                    return self.send(200, snapshot(triage, thread))
                self.send(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as e:
                self.send(400, {"error": f"bad request: {e}"})
    return H


if __name__ == "__main__":
    load_env()
    samples = {p.stem: p.read_text().splitlines() for p in sorted(SAMPLES.glob("*.jsonl"))}
    port = int(os.environ.get("PORT", 8000))
    print(f"Open http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), make_handler(Triage(ToolBox(), Narrator.from_env()), samples)).serve_forever()
