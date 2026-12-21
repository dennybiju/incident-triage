"""Optional narrative writer using any OpenAI-compatible endpoint. It sees only the structured findings and
cannot change classification, priority or actions."""
import json
import os
import urllib.request
from urllib.parse import urlparse


class Narrator:
    def __init__(self, base_url, api_key, model, timeout=60):
        self.base_url, self.api_key, self.model, self.timeout = base_url.rstrip("/"), api_key, model, timeout

    @classmethod
    def from_env(cls):
        url, model = os.environ.get("LLM_BASE_URL"), os.environ.get("LLM_MODEL")
        return cls(url, os.environ.get("LLM_API_KEY", ""), model) if url and model else None

    def summarise(self, incidents):
        brief = [{"id": i["id"], "category": i["category"], "priority": i["priority"], "alerts": i["alert_ids"],
                  "hosts": i["hosts"], "evidence": i["evidence"]} for i in incidents]
        body = {"model": self.model, "temperature": 0, "messages": [
            {"role": "system", "content": "You write a three-sentence plain-language summary of security incident "
             "findings for a non-expert. Use only the facts given. Mention alert ids only if they appear in the data. "
             "Do not recommend actions."},
            {"role": "user", "content": json.dumps(brief)}]}
        req = urllib.request.Request(self.base_url + "/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        local = urlparse(self.base_url).hostname in ("localhost", "127.0.0.1")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({})) if local else urllib.request.build_opener()
        with opener.open(req, timeout=self.timeout) as r:
            return json.loads(r.read())["choices"][0]["message"]["content"].strip()
