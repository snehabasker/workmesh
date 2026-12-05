"""Expense agent: checks the reports waiting for the caller's approval, and approves the clean
ones - only after the person confirms.

* expense_audit    - RaaS `Expense_Lines` (pending, approver = caller) + the written policy
                     (REST) -> rules engine -> findings; optional Claude summary through the
                     privacy gateway (pseudonymised, purpose-minimised).
* approve_expenses - proposes the policy-clean reports, then stops in INPUT_REQUIRED. Only a
                     reply in the same task approves, and only reports from *that* proposal:
                     nothing in a memo, a summary or another message can add one. Without the
                     `expenses.approve` scope the task goes to AUTH_REQUIRED instead.
"""

from __future__ import annotations

import json
import re

import httpx

from workmesh.a2a import protocol as p
from workmesh.a2a.server import RequestContext, TaskUpdater
from workmesh.agents import policy as pol
from workmesh.agents.common import MeshConfig, tenant_connector
from workmesh.agents.llm import AUDIT_SYSTEM, AuditNarrative, LLMUnavailable, PrivacyGateway
from workmesh.integration.connector import Conflict, Forbidden
from workmesh.pii.detect import PIIDetector
from workmesh.pii.mask import Pseudonymizer
from workmesh.pii.minimize import minimize

AGENT_ID = "expense-agent"
SKILLS = [
    {"id": "expense_audit", "name": "Expense policy check",
     "description": "Checks expense reports waiting for your approval against the expense "
                    "policy and lists every violation with the rule it breaks.",
     "tags": ["finance", "expenses", "policy"],
     "examples": ["Which of my team's expense reports break policy?"],
     "scopes": ["expenses.read"]},
    {"id": "approve_expenses", "name": "Approve expense reports",
     "description": "Proposes the policy-clean reports waiting for you and approves them "
                    "after you confirm (task state input-required).",
     "tags": ["finance", "expenses", "approval"],
     "examples": ["Approve the clean expense reports"],
     "scopes": ["expenses.read", "expenses.approve"]},
]
SCOPES = {s["id"]: s["scopes"] for s in SKILLS}
REPORT_ID = re.compile(r"ER-\d{4}-\d{5}")


def pick_skill(text: str) -> str:
    return "approve_expenses" if re.search(r"\bapprov", text.lower()) else "expense_audit"


class ExpenseExecutor:
    def __init__(self, cfg: MeshConfig, http: httpx.AsyncClient, detector: PIIDetector,
                 llm: PrivacyGateway | None = None) -> None:
        self.cfg, self.http, self.detector = cfg, http, detector
        self.llm = llm or PrivacyGateway(None)

    async def execute(self, ctx: RequestContext, u: TaskUpdater) -> None:
        if ctx.state.get("proposed") is not None:  # resuming after input-required
            await self._confirm(ctx, u)
            return
        skill = ctx.skill or pick_skill(ctx.text)
        if skill not in SCOPES:
            await u.reject(f"Unknown skill {skill!r}.")
            return
        missing = set(SCOPES[skill]) - ctx.principal.scopes
        if missing:
            await u.auth_required(
                "Approving needs your explicit permission to approve expenses on your behalf, "
                "which this sign-in did not grant.",
                {"required_scope": " ".join(sorted(missing)),
                 "how": "sign in again and tick 'Approve expense reports'"})
            return
        conn = tenant_connector(self.cfg, self.http, AGENT_ID, ctx.principal, SCOPES[skill])
        try:
            rows, findings, pending = await self._audit(conn, ctx.principal.sub, u)
        except Forbidden as e:
            await u.auth_required(f"Missing permission '{e.scope}'.",
                                  {"required_scope": e.scope})
            return
        if skill == "expense_audit":
            await self._report(rows, findings, pending, u)
        else:
            await self._propose(ctx, rows, findings, pending, u)

    async def _audit(self, conn, me: str, u: TaskUpdater) -> tuple[list, list, dict]:
        await u.working("Pulling pending expense lines (RaaS) and the expense policy (REST)...")
        rows = await conn.raas("Expense_Lines", Approver_ID=me, Status="Submitted")
        policy = await conn.expense_policy()
        findings = pol.check(rows, policy)
        pending: dict[str, dict] = {}
        for r in rows:
            rep = pending.setdefault(r["Report_ID"], {"report_id": r["Report_ID"],
                                                      "employee": r["Worker"],
                                                      "total": 0.0, "lines": 0})
            rep["total"] = round(rep["total"] + float(r["Amount"]), 2)
            rep["lines"] += 1
        return rows, findings, pending

    async def _narrative(self, rows: list[dict], findings: list[dict]) -> tuple[str, str]:
        if not findings:
            return "No policy issues in the reports waiting for you.", "rules"
        pseudo = Pseudonymizer(self.detector)
        flagged = {f["line_id"] for f in findings}
        lines = minimize([r for r in rows if r["Line_ID"] in flagged], "expense_audit", pseudo)
        payload = json.dumps({"findings": [{k: f[k] for k in ("report_id", "line_id", "rule",
                                                               "detail")} for f in findings],
                              "lines": lines}, ensure_ascii=False)
        try:
            out = await self.llm.parse(purpose="expense_audit", system=AUDIT_SYSTEM,
                                       content=payload, schema=AuditNarrative, pseudo=pseudo)
            return pseudo.rehydrate(out.summary, allow={"PERSON"}), "claude"
        except LLMUnavailable:
            reports = sorted({f["report_id"] for f in findings if f["kind"] == "policy"})
            rules = sorted({f["rule"] for f in findings if f["kind"] == "policy"})
            text = (f"{len(reports)} report(s) break policy ({', '.join(rules)})."
                    if reports else "No policy violations.")
            sec = [f for f in findings if f["kind"] == "security"]
            if sec:
                text += (f" {len(sec)} memo(s) contain instructions aimed at an AI assistant; "
                         "they were ignored and those reports need a human look.")
            return text, "rules" + (" (LLM unavailable)" if self.llm.enabled else "")

    async def _report(self, rows, findings, pending, u: TaskUpdater) -> None:
        summary, how = await self._narrative(rows, findings)
        bad = sorted({f["report_id"] for f in findings})
        await u.artifact("expense_findings", p.data_part({
            "pending_reports": len(pending), "findings": findings,
            "reports": [pending[r] for r in bad]}),
            metadata={"surface": "RaaS+REST", "summarised_by": how, "refs": bad})
        await u.complete(f"{len(pending)} report(s) are waiting for you. {summary}")

    async def _propose(self, ctx, rows, findings, pending, u: TaskUpdater) -> None:
        held = {f["report_id"] for f in findings}
        clean = [pending[r] for r in sorted(pending) if r not in held]
        if not clean:
            await u.complete(f"None of the {len(pending)} pending report(s) is policy-clean; "
                             "nothing to approve.")
            return
        ctx.state.update(proposed=[c["report_id"] for c in clean], skill="approve_expenses")
        total = sum(c["total"] for c in clean)
        listing = "; ".join(f"{c['report_id']} {c['employee']} €{c['total']:.2f}" for c in clean)
        await u.input_required(
            f"{len(clean)} report(s) are policy-clean (€{total:.2f} in total): {listing}. "
            f"{len(held)} held back for review. Reply 'approve' to approve all of these, "
            "'approve <report ids>' for some, or 'cancel'.",
            {"proposed": clean, "held_back": sorted(held)})

    async def _confirm(self, ctx: RequestContext, u: TaskUpdater) -> None:
        proposed: list[str] = ctx.state["proposed"]
        text = ctx.text.lower()
        if re.search(r"\b(cancel|no|stop|don'?t)\b", text):
            ctx.state["proposed"] = None
            await u.complete("OK - nothing was approved.")
            return
        if not re.search(r"\b(approve|yes|confirm)\b", text) and "approve" not in ctx.data:
            await u.input_required("Please reply 'approve', 'approve <report ids>' or "
                                   "'cancel'.", {"proposed": proposed})
            return
        asked = set(REPORT_ID.findall(ctx.text)) | set(ctx.data.get("approve") or [])
        chosen = [r for r in proposed if not asked or r in asked]
        ignored = sorted(asked - set(proposed))
        conn = tenant_connector(self.cfg, self.http, AGENT_ID, ctx.principal,
                                SCOPES["approve_expenses"])
        done, failed = [], []
        await u.working(f"Approving {len(chosen)} report(s)...")
        for rid in chosen:
            try:
                await conn.approve(rid, confirmation_ref=ctx.message["messageId"])
                done.append(rid)
            except (Conflict, Forbidden) as e:
                failed.append({"report_id": rid, "reason": str(e)[:200]})
        ctx.state["proposed"] = None
        await u.artifact("approvals", p.data_part({"approved": done, "failed": failed,
                                                   "ignored_not_proposed": ignored}),
                         metadata={"confirmation_ref": ctx.message["messageId"],
                                   "refs": done})
        msg = f"Approved {len(done)} report(s): {', '.join(done) or 'none'}."
        if ignored:
            msg += f" Not approved (were not in the proposal): {', '.join(ignored)}."
        if failed:
            msg += f" {len(failed)} could not be approved."
        await u.complete(msg)
