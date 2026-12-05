"""Concierge: the one agent the employee talks to. It owns no data; it delegates over A2A.

Per request:
1. plan - Claude (through the privacy gateway, pseudonymised) or deterministic rules;
2. discover - fetch each specialist's Agent Card, verify its signature, pick the JSON-RPC
   interface; the HR agent's extended card (authenticated) reveals `comp_review`;
3. delegate - exchange the user's token for one bound to that specialist (RFC 8693, the
   concierge recorded in `act`), stream the sub-task over SSE, relay progress;
4. interrupt - a sub-task in INPUT_REQUIRED / AUTH_REQUIRED puts the concierge task in the same
   state; the user's reply on the concierge task is forwarded to the *same* sub-task;
5. finish - one answer, every specialist artifact attached with its source agent and task id,
   plus a delegation trace (agent, skill, task, state, scopes actually held).
"""

from __future__ import annotations

import contextlib
import re

import httpx

from workmesh.a2a import protocol as p
from workmesh.a2a.client import A2AClient, fetch_card
from workmesh.a2a.server import RequestContext, TaskUpdater
from workmesh.agents import expense, hr
from workmesh.agents.common import MeshConfig
from workmesh.agents.llm import ROUTER_SYSTEM, LLMUnavailable, PrivacyGateway, RoutePlan
from workmesh.auth.client import ExchangeTokenProvider
from workmesh.pii.detect import PIIDetector
from workmesh.pii.mask import Pseudonymizer

AGENT_ID = "concierge-agent"
SKILLS = [{"id": "assistant", "name": "HR & Finance assistant",
           "description": "Ask about your team, leave balances, pay bands and the expense "
                          "reports waiting for you; it delegates to specialist agents and "
                          "asks before doing anything on your behalf.",
           "tags": ["hr", "finance", "orchestrator"],
           "examples": ["Which of my team's expense reports break policy, and who on my "
                        "team has more than 20 days of leave left?"],
           "scopes": ["hr.directory.read", "hr.comp.read", "timeoff.read", "expenses.read",
                      "expenses.approve"]}]
LABEL = {"hr-agent": "HR", "expense-agent": "Expenses"}
EXPENSE_WORDS = re.compile(r"\b(expense|receipt|reimburs|claim|approv|hotel|policy)", re.I)
HR_WORDS = re.compile(r"\b(team|report to|reports to|leave|vacation|holiday|time off|days|"
                      r"pay|paid|salar|band|comp|org|who)\b", re.I)


def rule_plan(text: str) -> list[dict]:
    steps: list[dict] = []
    for clause in re.split(r",?\s+\band\b\s+|;|\?\s*", text):
        if not clause.strip():
            continue
        if EXPENSE_WORDS.search(clause):
            step = {"agent": "expense-agent", "skill": expense.pick_skill(clause),
                    "request": clause.strip()}
        elif HR_WORDS.search(clause):
            step = {"agent": "hr-agent", "skill": hr.pick_skill(clause),
                    "request": clause.strip()}
        else:
            continue
        if not any(s["agent"] == step["agent"] and s["skill"] == step["skill"] for s in steps):
            steps.append(step)
    return steps


class ConciergeExecutor:
    def __init__(self, cfg: MeshConfig, http: httpx.AsyncClient, detector: PIIDetector,
                 llm: PrivacyGateway | None = None) -> None:
        self.cfg, self.http, self.detector = cfg, http, detector
        self.llm = llm or PrivacyGateway(None)
        self._cards: dict[str, dict] = {}

    async def card(self, agent: str) -> dict:
        if agent not in self._cards:
            self._cards[agent] = await fetch_card(self.http, self.cfg.agent_urls[agent])
        return self._cards[agent]

    def _tokens(self, ctx: RequestContext, agent: str,
                scopes: set[str] | None = None) -> ExchangeTokenProvider:
        return ExchangeTokenProvider(self.http, self.cfg.token_url, AGENT_ID,
                                     self.cfg.secrets[AGENT_ID], ctx.principal.token, agent,
                                     scopes)

    async def skill_scopes(self, ctx: RequestContext, agent: str, skill: str) -> set[str] | None:
        """Least privilege per hop, read from the specialist's own Agent Card: the scopes its
        skill declares, limited to what the user consented to. The public card may not list a
        skill (comp_review); then the authenticated extended card is asked."""
        card = await self.card(agent)
        found = next((s for s in card["skills"] if s["id"] == skill), None)
        if found is None:
            try:
                ext = await A2AClient(self.http, card,
                                      self._tokens(ctx, agent).token).extended_card()
                found = next((s for s in ext["skills"] if s["id"] == skill), None)
            except Exception:
                found = None
        if found is None:
            return None
        declared = {sc for req in found.get("securityRequirements", [])
                    for sc in req["schemes"].get("oauth", {}).get("list", [])}
        return (declared & ctx.principal.scopes) or None

    async def _plan(self, ctx: RequestContext) -> tuple[list[dict], str]:
        if self.llm.enabled:
            try:
                skills = []
                for agent in ("hr-agent", "expense-agent"):
                    card = await self.card(agent)
                    # The extended card lists skills the public one hides; fall back quietly.
                    with contextlib.suppress(Exception):
                        card = await A2AClient(self.http, card,
                                               self._tokens(ctx, agent).token).extended_card()
                    skills += [f"- {agent} / {s['id']}: {s['description']}"
                               for s in card["skills"]]
                pseudo = Pseudonymizer(self.detector)
                plan = await self.llm.parse(
                    purpose="routing", system=ROUTER_SYSTEM.format(skills="\n".join(skills)),
                    content=ctx.text, schema=RoutePlan, pseudo=pseudo)
                known = {"hr-agent": set(hr.SCOPES), "expense-agent": set(expense.SCOPES)}
                steps = [{"agent": s.agent, "skill": s.skill,
                          "request": pseudo.rehydrate(s.request)}
                         for s in plan.steps if s.skill in known[s.agent]]
                if steps or plan.clarification:
                    return steps, "claude"
            except LLMUnavailable:
                return rule_plan(ctx.text), "rules (LLM unavailable)"
        return rule_plan(ctx.text), "rules"

    async def execute(self, ctx: RequestContext, u: TaskUpdater) -> None:
        st = ctx.state
        if st.get("pending"):
            pend = st.pop("pending")
            res = await self._delegate(ctx, u, pend["agent"], pend["skill"],
                                       parts=ctx.message["parts"], task_id=pend["task_id"])
        elif st.get("retry"):  # after AUTH_REQUIRED: same step, with the user's new token
            step = st.pop("retry")
            res = await self._delegate(ctx, u, step["agent"], step["skill"],
                                       parts=[p.text_part(step["request"])])
        else:
            steps, planner = await self._plan(ctx)
            st.update(planner=planner, steps=steps, results=[], next=0)
            if not steps:
                await u.input_required("I can help with your team, leave balances, pay bands "
                                       "and expense reports waiting for your approval. What "
                                       "would you like to know?")
                st["pending"] = None
                st.pop("steps")
                return
            await u.working(f"Plan ({planner}): " + "; ".join(
                f"{LABEL[s['agent']]} -> {s['skill']}" for s in steps))
            res = None
        while True:
            if res is not None:
                st["results"].append(res)
                if res["state"] == p.INPUT_REQUIRED:
                    st["pending"] = res
                    await u.input_required(f"{LABEL[res['agent']]} agent: {res['text']}",
                                           res["data"] or None)
                    return
                if res["state"] == p.AUTH_REQUIRED:
                    st["retry"] = st["steps"][st["next"] - 1]
                    await u.auth_required(f"{LABEL[res['agent']]} agent: {res['text']}",
                                          {**res["data"], "agent": res["agent"]})
                    return
            if st["next"] >= len(st["steps"]):
                break
            step = st["steps"][st["next"]]
            st["next"] += 1
            res = await self._delegate(ctx, u, step["agent"], step["skill"],
                                       parts=[p.text_part(step["request"])])
        await self._finish(st, u)

    async def _delegate(self, ctx: RequestContext, u: TaskUpdater, agent: str, skill: str,
                        parts: list[dict], task_id: str | None = None) -> dict:
        card = await self.card(agent)
        tokens = self._tokens(ctx, agent, await self.skill_scopes(ctx, agent, skill))
        client = A2AClient(self.http, card, tokens.token)
        msg = p.user_message(*parts, task_id=task_id,
                             metadata=None if task_id else {"skill": skill})
        result = {"agent": agent, "skill": skill, "task_id": task_id, "state": "",
                  "text": "", "data": {}, "scopes": ""}
        async for ev in client.stream(msg):
            if "task" in ev:
                result["task_id"] = ev["task"]["id"]
            elif "artifactUpdate" in ev:
                art = ev["artifactUpdate"]["artifact"]
                await u.artifact(f"{LABEL[agent]}: {art.get('name', '')}", *art["parts"],
                                 metadata={**(art.get("metadata") or {}), "source_agent": agent,
                                           "source_task": result["task_id"]})
            elif "statusUpdate" in ev:
                status = ev["statusUpdate"]["status"]
                result["state"] = status["state"]
                text = p.message_text(status.get("message") or {})
                if status["state"] == p.WORKING and text:
                    await u.working(f"{LABEL[agent]} agent: {text}")
                elif status["state"] != p.WORKING:
                    result["text"] = text
                    result["data"] = p.message_data(status.get("message") or {})
        result["scopes"] = tokens.scope
        return result

    async def _finish(self, st: dict, u: TaskUpdater) -> None:
        results = st["results"]
        # Only the last result per sub-task counts (a resumed task reports twice).
        final: dict[str, dict] = {}
        for r in results:
            final[r["task_id"]] = r
        lines = [f"{LABEL[r['agent']]}: {r['text']}" for r in final.values() if r["text"]]
        trace = [{k: r[k] for k in ("agent", "skill", "task_id", "state", "scopes")}
                 for r in results]
        await u.complete("\n".join(lines) or "Done.",
                         {"planner": st.get("planner"), "delegations": trace})
