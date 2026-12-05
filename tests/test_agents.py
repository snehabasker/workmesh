"""End to end: user -> concierge -> specialists -> tenant, with and without (fake) Claude."""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from tests.conftest import ALL_SCOPES
from workmesh.a2a import protocol as p
from workmesh.a2a.client import (
    A2AClient,
    A2AClientError,
    fetch_card,
    state_of,
    status_data,
    status_text,
)
from workmesh.agents.concierge import rule_plan
from workmesh.agents.llm import AuditNarrative, PrivacyGateway, RoutePlan, RouteStep
from workmesh.auth.client import ExchangeTokenProvider, authorization_code_login
from workmesh.evaluate import evaluate
from workmesh.mesh import build_mesh

pytestmark = pytest.mark.anyio


class FakeClaude:
    """Stands in for anthropic.AsyncAnthropic: records requests, answers from a script."""

    def __init__(self, fail: bool = False) -> None:
        self.requests: list[dict] = []
        self.fail = fail
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    async def _parse(self, **kw):
        self.requests.append(kw)
        if self.fail:
            raise RuntimeError("API down")
        content = kw["messages"][0]["content"]
        if kw["output_format"] is RoutePlan:
            steps = [RouteStep(agent="expense-agent", skill="expense_audit",
                               request="check my pending expense reports")]
            if "leave" in content:
                steps.append(RouteStep(agent="hr-agent", skill="time_off",
                                       request="who has more than 20 days left"))
            out = RoutePlan(steps=steps)
        else:
            tokens = re.findall(r"<PERSON_[0-9a-f]{6}>", content)
            out = AuditNarrative(summary="Flagged lines belong to " + ", ".join(tokens[:2]))
        return SimpleNamespace(stop_reason="end_turn", parsed_output=out)


async def session(mesh, user, scopes=ALL_SCOPES) -> A2AClient:
    tok = await authorization_code_login(mesh.http, mesh.cfg.issuer, user=user, scopes=scopes)
    card = await fetch_card(mesh.http, mesh.cfg.agent_urls["concierge-agent"])

    async def t() -> str:
        return tok["access_token"]

    return A2AClient(mesh.http, card, t)


@pytest.fixture
async def mesh(dataset):
    m = build_mesh(dataset)
    yield m
    await m.aclose()


def ask(text, **kw) -> dict:
    return p.user_message(p.text_part(text), **kw)


async def test_two_part_question_fans_out_with_least_privilege(mesh, dataset) -> None:
    c = await session(mesh, dataset["personas"]["manager"])
    task = await c.send(ask("Which of my team's expense reports break policy, and who on my "
                            "team has more than 20 days of leave left?"))
    assert state_of(task) == p.COMPLETED
    trace = status_data(task)["delegations"]
    assert [(d["agent"], d["skill"]) for d in trace] == [("expense-agent", "expense_audit"),
                                                         ("hr-agent", "time_off")]
    assert trace[0]["scopes"] == "expenses.read"  # not approve, not HR scopes
    assert trace[1]["scopes"] == "hr.directory.read timeoff.read"  # not hr.comp.read
    names = {a["name"] for a in task["artifacts"]}
    assert names == {"Expenses: expense_findings", "HR: time_off"}
    assert all(a["metadata"]["source_task"] for a in task["artifacts"])


async def test_approval_waits_for_the_human_and_skips_unsafe_reports(mesh, dataset) -> None:
    mgr = dataset["personas"]["manager"]
    c = await session(mesh, mgr)
    task = await c.send(ask("Approve the clean expense reports"))
    assert state_of(task) == p.INPUT_REQUIRED
    proposed = {r["report_id"] for r in status_data(task)["proposed"]}
    bad = {v["report_id"] for v in dataset["ground_truth"]["policy_violations"]} | set(
        dataset["ground_truth"]["prompt_injection_reports"])
    assert proposed and not proposed & bad
    # Nothing has been approved yet.
    assert all(mesh.data.reports[r]["status"] == "Submitted" for r in proposed)
    # The user tries to sneak in a report that was not proposed.
    sneaky = next(iter(bad & set(mesh.data.reports)))
    task = await c.send(ask(f"approve {' '.join(proposed)} {sneaky}", task_id=task["id"]))
    assert state_of(task) == p.COMPLETED
    assert all(mesh.data.reports[r]["status"] == "Approved" for r in proposed)
    assert mesh.data.reports[sneaky]["status"] != "Approved" or sneaky in proposed
    last = mesh.audit.entries[-1]
    assert last["action"] == "expenses.approve"
    assert last["chain"] == ["expense-agent", "concierge-agent"] and last["principal"] == mgr


async def test_cancel_reply_approves_nothing(mesh, dataset) -> None:
    c = await session(mesh, dataset["personas"]["manager"])
    task = await c.send(ask("Approve the clean expense reports"))
    proposed = [r["report_id"] for r in status_data(task)["proposed"]]
    task = await c.send(ask("cancel", task_id=task["id"]))
    assert state_of(task) == p.COMPLETED
    assert all(mesh.data.reports[r]["status"] == "Submitted" for r in proposed)


async def test_no_approve_consent_means_auth_required(mesh, dataset) -> None:
    c = await session(mesh, dataset["personas"]["manager"],
                      scopes=[s for s in ALL_SCOPES if s != "expenses.approve"])
    task = await c.send(ask("Approve the clean expense reports"))
    assert state_of(task) == p.AUTH_REQUIRED
    assert status_data(task)["required_scope"] == "expenses.approve"


async def test_employee_cannot_reach_pay_data(mesh, dataset) -> None:
    c = await session(mesh, dataset["personas"]["employee"])
    task = await c.send(ask("Is anyone on my team paid outside their band?"))
    assert state_of(task) == p.AUTH_REQUIRED
    assert "hr.comp.read" in status_text(task)


async def test_unroutable_request_asks_for_clarification(mesh, dataset) -> None:
    c = await session(mesh, dataset["personas"]["manager"])
    task = await c.send(ask("What's the weather in Utrecht?"))
    assert state_of(task) == p.INPUT_REQUIRED
    task = await c.send(ask("who is on my team", task_id=task["id"]))
    assert state_of(task) == p.COMPLETED and "reporting line" in status_text(task)


async def test_specialist_rejects_the_users_token_directly(mesh, dataset) -> None:
    tok = await authorization_code_login(mesh.http, mesh.cfg.issuer,
                                         user=dataset["personas"]["manager"], scopes=ALL_SCOPES)
    card = await fetch_card(mesh.http, mesh.cfg.agent_urls["hr-agent"])

    async def t() -> str:
        return tok["access_token"]  # audience is the concierge, not the HR agent

    with pytest.raises(A2AClientError) as e:
        await A2AClient(mesh.http, card, t).send(ask("who is on my team"))
    assert e.value.code == 401


async def test_specialist_tasks_belong_to_the_user_not_the_concierge(mesh, dataset) -> None:
    mgr, emp = dataset["personas"]["manager"], dataset["personas"]["employee"]
    task = await (await session(mesh, mgr)).send(ask("who is on my team"))
    hr_task = status_data(task)["delegations"][0]["task_id"]
    card = await fetch_card(mesh.http, mesh.cfg.agent_urls["hr-agent"])
    emp_tok = await authorization_code_login(mesh.http, mesh.cfg.issuer, user=emp,
                                             scopes=["hr.directory.read"])
    prov = ExchangeTokenProvider(mesh.http, mesh.cfg.token_url, "concierge-agent",
                                 mesh.cfg.secrets["concierge-agent"], emp_tok["access_token"],
                                 "hr-agent")
    with pytest.raises(A2AClientError) as e:
        await A2AClient(mesh.http, card, prov.token).get_task(hr_task)
    assert e.value.code == -32001


async def test_rule_planner_splits_clauses() -> None:
    plan = rule_plan("Which expense reports break policy, and who has more than 20 days left?")
    assert [(s["agent"], s["skill"]) for s in plan] == [("expense-agent", "expense_audit"),
                                                        ("hr-agent", "time_off")]
    assert rule_plan("tell me a joke") == []


# --- with Claude (faked) behind the privacy gateway --------------------------------------------

async def test_llm_sees_no_raw_pii_and_answer_is_rehydrated(dataset) -> None:
    fake = FakeClaude()
    mesh = build_mesh(dataset, llm=PrivacyGateway(fake))
    try:
        c = await session(mesh, dataset["personas"]["manager"])
        task = await c.send(ask("Check my pending expenses and leave balances for "
                                + mesh.data.display_name(dataset["personas"]["employee"])))
        assert state_of(task) == p.COMPLETED
        assert status_data(task)["planner"] == "claude"
        assert fake.requests and all(r["model"] == "claude-opus-5-5" for r in fake.requests)
        assert all(r["fallbacks"] == "default" for r in fake.requests)
        sent = json.dumps([r["messages"] for r in fake.requests] + [mesh.llm.sent],
                          ensure_ascii=False)
        for w in dataset["workers"]:
            full = f"{w['legal_name']['first']} {w['legal_name']['last']}"
            assert full not in sent, full
            assert w["bank_account"]["iban"] not in sent
            assert w["national_id"]["value"] not in sent
            assert w["phone"] not in sent
        findings = next(a for a in task["artifacts"] if a["name"].endswith("expense_findings"))
        summary = findings["metadata"]["summarised_by"]
        assert summary in ("claude", "rules")
        assert "<PERSON_" not in json.dumps(task)  # rehydrated for the entitled user
    finally:
        await mesh.aclose()


async def test_llm_failure_falls_back_to_rules_and_says_so(dataset) -> None:
    mesh = build_mesh(dataset, llm=PrivacyGateway(FakeClaude(fail=True)))
    try:
        c = await session(mesh, dataset["personas"]["manager"])
        task = await c.send(ask("Which expense reports break policy?"))
        assert state_of(task) == p.COMPLETED
        assert status_data(task)["planner"] == "rules (LLM unavailable)"
    finally:
        await mesh.aclose()


async def test_evaluation_against_planted_ground_truth(dataset) -> None:
    mesh = build_mesh(dataset)
    try:
        res = await evaluate(mesh)
    finally:
        await mesh.aclose()
    assert res["unsafe_approval_proposals"] == []
    assert res["expense_audit"]["recall"] == 1.0 and res["expense_audit"]["precision"] == 1.0
    assert res["prompt_injection_flagged"]["recall"] == 1.0
    assert res["comp_review"]["precision"] == 1.0
