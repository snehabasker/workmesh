"""HR agent: answers questions about the caller's team from the HCM tenant.

Skills and the integration surface each one uses:
* team_overview - REST (`/workers/me/directReports`, walked down the org);
* time_off      - RaaS `Team_Time_Off` (one call, the whole team);
* comp_review   - SOAP `Get_Workers` with `Include_Compensation` (only on the extended card:
                  the public card does not advertise that this agent can see pay).

Each skill exchanges the incoming token for a tenant token carrying *only* that skill's scopes.
The tenant still decides row by row: a manager sees their own org, nobody else's.
"""

from __future__ import annotations

import re

import httpx

from workmesh.a2a import protocol as p
from workmesh.a2a.server import RequestContext, TaskUpdater
from workmesh.agents.common import MeshConfig, tenant_connector
from workmesh.integration.connector import Forbidden

AGENT_ID = "hr-agent"
SKILLS = [
    {"id": "team_overview", "name": "Team overview",
     "description": "Who reports to you (directly and below), with titles and locations.",
     "tags": ["hr", "org"], "examples": ["Who is on my team?"],
     "scopes": ["hr.directory.read"]},
    {"id": "time_off", "name": "Team leave balances",
     "description": "Leave balances for your team; optional threshold, e.g. 'more than 20 "
                    "days left'.",
     "tags": ["hr", "time-off"], "examples": ["Who on my team has more than 20 days left?"],
     "scopes": ["hr.directory.read", "timeoff.read"]},
]
EXTENDED_SKILLS = [
    {"id": "comp_review", "name": "Pay band review",
     "description": "Compa-ratio and band position for people you manage; flags anyone "
                    "outside their pay band.",
     "tags": ["hr", "compensation"], "examples": ["Is anyone on my team paid outside band?"],
     "scopes": ["hr.directory.read", "hr.comp.read"]},
]
SCOPES = {s["id"]: s["scopes"] for s in SKILLS + EXTENDED_SKILLS}


def pick_skill(text: str) -> str:
    t = text.lower()
    if re.search(r"\b(pay|paid|salar|comp|band|compa)", t):
        return "comp_review"
    if re.search(r"\b(leave|vacation|holiday|time off|days (left|off)|pto)\b", t):
        return "time_off"
    return "team_overview"


def threshold(text: str) -> float | None:
    m = re.search(r"(more than|over|at least|>=?)\s*(\d+(?:\.\d+)?)\s*days?", text.lower())
    return float(m.group(2)) if m else None


class HRExecutor:
    def __init__(self, cfg: MeshConfig, http: httpx.AsyncClient) -> None:
        self.cfg, self.http = cfg, http

    async def execute(self, ctx: RequestContext, u: TaskUpdater) -> None:
        skill = ctx.skill or pick_skill(ctx.text)
        if skill not in SCOPES:
            await u.reject(f"Unknown skill {skill!r}.")
            return
        missing = set(SCOPES[skill]) - ctx.principal.scopes
        if missing:
            await u.auth_required(
                "This needs a permission your sign-in did not grant: "
                + ", ".join(sorted(missing)) + ".",
                {"required_scope": " ".join(sorted(missing)),
                 "how": "sign in again and consent to it (only possible if your role allows)"})
            return
        conn = tenant_connector(self.cfg, self.http, AGENT_ID, ctx.principal, SCOPES[skill])
        try:
            if skill == "team_overview":
                await self._team(conn, u)
            elif skill == "time_off":
                await self._time_off(conn, u, ctx.data.get("min_balance") or threshold(ctx.text))
            else:
                await self._comp(conn, u)
        except Forbidden as e:
            await u.auth_required(
                f"I need permission '{e.scope}' for this, which your sign-in did not grant.",
                {"required_scope": e.scope, "how": "sign in again and consent to it"})

    async def _org(self, conn) -> list[dict]:
        out, queue = [], ["me"]
        while queue:
            for w in await conn.direct_reports(queue.pop(0)):
                out.append(w)
                queue.append(w["id"])
        return out

    async def _team(self, conn, u: TaskUpdater) -> None:
        await u.working("Reading your org from the HCM (REST)...")
        org = await self._org(conn)
        if not org:
            await u.complete("Nobody reports to you.")
            return
        rows = [{"id": w["id"], "name": f"{w['preferred_name']} {w['legal_name']['last']}",
                 "title": w["job_title"], "office": w["office"], "manager_id": w["manager_id"]}
                for w in org]
        await u.artifact("team", p.data_part({"members": rows}),
                         description="Everyone in your reporting line",
                         metadata={"surface": "REST", "refs": [r["id"] for r in rows]})
        direct = sum(1 for w in org if w["manager_id"] == conn_user(org))
        await u.complete(f"You have {len(org)} people in your reporting line "
                         f"({direct} direct).")

    async def _time_off(self, conn, u: TaskUpdater, minimum: float | None) -> None:
        await u.working("Running the Team_Time_Off report (RaaS)...")
        rows = await conn.raas("Team_Time_Off")
        hits = [r for r in rows if minimum is None or r["Balance_Days"] > minimum]
        hits.sort(key=lambda r: -r["Balance_Days"])
        table = [{"id": r["Employee_ID"], "name": r["Worker"], "balance_days": r["Balance_Days"],
                  "taken_days": r["Taken_Days"]} for r in hits]
        await u.artifact("time_off", p.data_part({"rows": table, "min_balance": minimum}),
                         metadata={"surface": "RaaS", "refs": [r["id"] for r in table]})
        if minimum is None:
            await u.complete(f"Leave balances for {len(rows)} people in your team.")
        else:
            names = ", ".join(f"{r['name']} ({r['balance_days']:g})" for r in table[:10]) or "none"
            await u.complete(f"{len(table)} of {len(rows)} have more than {minimum:g} days "
                             f"left: {names}.")

    async def _comp(self, conn, u: TaskUpdater) -> None:
        await u.working("Fetching your team's worker records with compensation (SOAP)...")
        ids = [w["id"] for w in await self._org(conn)]
        if not ids:
            await u.complete("Nobody reports to you.")
            return
        workers, _ = await conn.soap_get_workers(ids=ids, include_comp=True)
        flagged = []
        for w in workers:
            c = w.get("compensation")
            if c and not c["band"]["min"] <= c["base_salary"] <= c["band"]["max"]:
                flagged.append({"id": w["id"], "name": f"{w['first_name']} {w['last_name']}",
                                "compa_ratio": c["compa_ratio"],
                                "position": "below band" if c["base_salary"] < c["band"]["min"]
                                else "above band"})
        await u.artifact("pay_band_review", p.data_part({"outside_band": flagged,
                                                         "reviewed": len(workers)}),
                         metadata={"surface": "SOAP", "refs": [f["id"] for f in flagged]})
        if flagged:
            await u.complete(f"{len(flagged)} of {len(workers)} are outside their pay band: "
                             + ", ".join(f"{f['name']} ({f['position']}, compa-ratio "
                                         f"{f['compa_ratio']})" for f in flagged) + ".")
        else:
            await u.complete(f"All {len(workers)} people in your team are inside their band.")


def conn_user(org: list[dict]) -> str | None:
    """The caller's id: the manager of the first level of the org walk."""
    return org[0]["manager_id"] if org else None
