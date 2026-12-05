"""Mock HCM/Finance tenant with the three integration surfaces enterprise HR systems expose.

* SOAP  `POST /ccx/service/{tenant}/Human_Resources/v45.0` - `Get_Workers` in the style of the
  Workday Web Services (WWS) `bsvc` namespace: request references, response filter (paging),
  response groups. A simplified subset of element names, not the full WSDL.
* RaaS  `GET /ccx/service/customreport2/{tenant}/{owner}/{report}?format=json|csv` - Reports as a
  Service: a saved report exposed as a feed, prompts as query parameters, JSON as
  `{"Report_Entry": [...]}`.
* REST  `/ccx/api/v1/{tenant}/...` - resource-style JSON for workers and expense reports,
  including the one write (approve).

Every surface enforces the same `security.Access` rules, rate-limits per client (429 +
Retry-After) and writes one audit entry per request. XML is parsed with defusedxml (no DTDs,
no entity expansion: XXE and billion-laughs are not possible).
"""

from __future__ import annotations

import csv
import io
import math
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from defusedxml import ElementTree as SafeET
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from workmesh.auth.verify import AuthError, Principal, ScopeError, TokenVerifier
from workmesh.pii.audit import AuditLog
from workmesh.tenant.security import Access, TenantData

BSVC = "urn:com.workday/bsvc"
SOAPENV = "http://schemas.xmlsoap.org/soap/envelope/"
WWS_VERSION = "v45.0"
MAX_PAGE = 100


class RateLimiter:
    """Token bucket per client id."""

    def __init__(self, capacity: int = 60, refill_per_s: float = 30,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.capacity, self.refill, self.clock = capacity, refill_per_s, clock
        self.buckets: dict[str, tuple[float, float]] = {}

    def take(self, key: str) -> float:
        """0 if allowed, else seconds to wait."""
        now = self.clock()
        tokens, last = self.buckets.get(key, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - last) * self.refill)
        if tokens >= 1:
            self.buckets[key] = (tokens - 1, now)
            return 0.0
        self.buckets[key] = (tokens, now)
        return (1 - tokens) / self.refill


def _soap_fault(code: str, message: str, status: int = 500) -> Response:
    env = ET.Element(f"{{{SOAPENV}}}Envelope")
    fault = ET.SubElement(ET.SubElement(env, f"{{{SOAPENV}}}Body"), f"{{{SOAPENV}}}Fault")
    ET.SubElement(fault, "faultcode").text = f"SOAP-ENV:Client.{code}"
    ET.SubElement(fault, "faultstring").text = message
    return Response(ET.tostring(env, xml_declaration=True, encoding="utf-8"), status_code=status,
                    media_type="text/xml; charset=utf-8")


def _sub(parent: ET.Element, tag: str, text: Any = None, **attrs: str) -> ET.Element:
    el = ET.SubElement(parent, f"{{{BSVC}}}{tag}",
                       {f"{{{BSVC}}}{k}": v for k, v in attrs.items()})
    if text is not None:
        el.text = str(text)
    return el


def _flag(el: ET.Element | None, tag: str) -> bool:
    node = None if el is None else el.find(f"{{{BSVC}}}{tag}")
    return node is not None and (node.text or "").strip().lower() in ("true", "1")


def create_tenant_app(data: TenantData, verifier: TokenVerifier, audit: AuditLog,
                      limiter: RateLimiter | None = None) -> FastAPI:
    app = FastAPI(title="workmesh tenant (HCM / Finance)")
    tenant = data.meta["tenant"]
    limiter = limiter or RateLimiter()

    @app.exception_handler(AuthError)
    async def _auth(_: Request, e: AuthError) -> JSONResponse:
        return JSONResponse({"error": e.error, "error_description": str(e)}, status_code=401,
                            headers={"WWW-Authenticate": f'Bearer error="{e.error}"'})

    @app.exception_handler(ScopeError)
    async def _scope(_: Request, e: ScopeError) -> JSONResponse:
        scope = " ".join(sorted(e.missing))
        return JSONResponse({"error": "insufficient_scope", "error_description": str(e)},
                            status_code=403, headers={
                                "WWW-Authenticate": f'Bearer error="insufficient_scope", '
                                                    f'scope="{scope}"'})

    async def principal(request: Request) -> Principal:
        p = await verifier.from_header(request.headers.get("authorization"))
        wait = limiter.take(p.client_id or p.sub)
        if wait:
            raise HTTPException(429, "rate limited",
                                headers={"Retry-After": str(max(1, math.ceil(wait)))})
        return p

    def check_tenant(t: str) -> None:
        if t != tenant:
            raise HTTPException(404, "unknown tenant")

    def log(p: Principal, action: str, subjects: list[str], **detail: Any) -> None:
        audit.record(action, principal=p.sub, chain=p.actors, client=p.client_id,
                     subjects=subjects, **detail)

    # --- REST ------------------------------------------------------------------------------------
    @app.get("/ccx/api/v1/{t}/workers")
    def list_workers(t: str, search: str = "", limit: int = 20, offset: int = 0,
                     p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("hr.directory.read")
        acc = Access(data, p)
        limit = max(1, min(limit, MAX_PAGE))
        needle = search.casefold().strip()
        hits = [w for w in data.workers.values()
                if not needle or needle in f"{w['preferred_name']} {w['legal_name']['first']} "
                                           f"{w['legal_name']['last']}".casefold()
                or needle == w["id"].casefold()]
        page = hits[offset:offset + limit]
        log(p, "workers.list", [w["id"] for w in page], groups=["directory"], count=len(page))
        return {"total": len(hits), "data": [acc.project(w, {"directory"}) for w in page]}

    @app.get("/ccx/api/v1/{t}/workers/{wid}")
    def get_worker(t: str, wid: str, p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("hr.directory.read")
        wid = p.sub if wid == "me" else wid
        w = data.workers.get(wid)
        if w is None:
            raise HTTPException(404, "worker not found")
        acc = Access(data, p)
        groups = acc.groups_for(wid)
        log(p, "workers.get", [wid], groups=sorted(groups))
        return {**acc.project(w, groups), "_fieldGroups": sorted(groups)}

    @app.get("/ccx/api/v1/{t}/workers/{wid}/directReports")
    def direct_reports(t: str, wid: str, p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("hr.directory.read")
        wid = p.sub if wid == "me" else wid
        if wid not in data.workers:
            raise HTTPException(404, "worker not found")
        acc = Access(data, p)
        ids = data.reports_of.get(wid, [])
        log(p, "workers.directReports", ids, groups=["directory"], count=len(ids))
        return {"total": len(ids),
                "data": [acc.project(data.workers[i], {"directory"}) for i in ids]}

    def _report_view(r: dict) -> dict:
        return {**r, "worker_name": data.display_name(r["worker_id"]),
                "approver_name": data.display_name(r["approver_id"])}

    @app.get("/ccx/api/v1/{t}/expenseReports")
    def list_reports(t: str, status: str = "", approver: str = "", worker: str = "",
                     p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("expenses.read")
        acc = Access(data, p)
        approver = p.sub if approver == "me" else approver
        worker = p.sub if worker == "me" else worker
        rows = [r for r in data.reports.values() if acc.can_see_report(r)
                and (not status or r["status"] == status)
                and (not approver or r["approver_id"] == approver)
                and (not worker or r["worker_id"] == worker)]
        log(p, "expenses.list", sorted({r["worker_id"] for r in rows}), count=len(rows))
        return {"total": len(rows), "data": [_report_view(r) for r in rows]}

    @app.get("/ccx/api/v1/{t}/expenseReports/{rid}")
    def get_report(t: str, rid: str, p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("expenses.read")
        r = data.reports.get(rid)
        if r is None or not Access(data, p).can_see_report(r):
            raise HTTPException(404, "expense report not found")  # no existence oracle
        log(p, "expenses.get", [r["worker_id"]], report=rid)
        return _report_view(r)

    @app.get("/ccx/api/v1/{t}/expensePolicy")
    def policy(t: str, p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("expenses.read")
        return data.policy

    @app.post("/ccx/api/v1/{t}/expenseReports/{rid}/approve")
    async def approve(t: str, rid: str, request: Request,
                      p: Principal = Depends(principal)) -> dict:
        check_tenant(t)
        p.require("expenses.approve")
        body = await request.json() if await request.body() else {}
        r = data.reports.get(rid)
        acc = Access(data, p)
        if r is None or not acc.can_see_report(r):
            raise HTTPException(404, "expense report not found")
        if not acc.can_approve(r):
            raise HTTPException(409, f"cannot approve: status {r['status']}, approver "
                                     f"{'is' if r['approver_id'] == p.sub else 'is not'} you")
        r["status"] = "Approved"
        r["approved_by"] = p.sub
        r["approved_via"] = list(p.actors)
        log(p, "expenses.approve", [r["worker_id"]], report=rid,
            confirmation=str(body.get("confirmation_ref", ""))[:64])
        return _report_view(r)

    # --- RaaS ------------------------------------------------------------------------------------
    def _report_rows(name: str, p: Principal, prompts: dict[str, str]) -> tuple[list[dict],
                                                                                 list[str]]:
        acc = Access(data, p)
        if name == "Worker_Directory":
            p.require("hr.directory.read")
            cc = prompts.get("Cost_Center", "")
            ws = [w for w in data.workers.values() if not cc or w["cost_center"] == cc]
            return [{"Employee_ID": w["id"], "Worker": data.display_name(w["id"]),
                     "Business_Title": w["job_title"], "Cost_Center": w["cost_center"],
                     "Manager_ID": w["manager_id"] or "", "Location": w["office"],
                     "Email_Work": w["work_email"]} for w in ws], [w["id"] for w in ws]
        if name in ("Team_Time_Off", "Compensation_Review"):
            group, scope = (("time_off", "timeoff.read") if name == "Team_Time_Off"
                            else ("compensation", "hr.comp.read"))
            p.require(scope)
            mgr = prompts.get("Manager_ID") or p.sub
            if mgr not in data.workers:
                raise HTTPException(400, "unknown Manager_ID")
            team = [i for i in data.org_below(mgr) if group in acc.groups_for(i)]
            rows = []
            for i in team:
                w = data.workers[i]
                row = {"Employee_ID": i, "Worker": data.display_name(i),
                       "Business_Title": w["job_title"], "Manager_ID": w["manager_id"]}
                if group == "time_off":
                    t = w["time_off"]
                    row |= {"Allowance_Days": t["allowance_days"],
                            "Carried_Over_Days": t["carried_over_days"],
                            "Taken_Days": t["taken_days"], "Balance_Days": t["balance_days"]}
                else:
                    c = w["compensation"]
                    row |= {"Job_Level": w["job_level"], "Base_Pay": c["base_salary"],
                            "Currency": c["currency"], "Range_Min": c["band"]["min"],
                            "Range_Mid": c["band"]["mid"], "Range_Max": c["band"]["max"],
                            "Compa_Ratio": c["compa_ratio"]}
                rows.append(row)
            return rows, team
        if name == "Expense_Lines":
            p.require("expenses.read")
            status = prompts.get("Status", "")
            approver = prompts.get("Approver_ID", "")
            rows, subjects = [], []
            for r in data.reports.values():
                if not acc.can_see_report(r) or (status and r["status"] != status) or (
                        approver and r["approver_id"] != approver):
                    continue
                subjects.append(r["worker_id"])
                for x in r["lines"]:
                    rows.append({"Report_ID": r["id"], "Employee_ID": r["worker_id"],
                                 "Worker": data.display_name(r["worker_id"]),
                                 "Approver_ID": r["approver_id"], "Status": r["status"],
                                 "Line_ID": x["id"], "Date": x["date"],
                                 "Category": x["category"], "Merchant": x["merchant"],
                                 "Amount": x["amount"], "Currency": x["currency"],
                                 "Receipt": x["receipt"], "Memo": x["memo"],
                                 "Nights": x.get("nights", ""),
                                 "Nightly_Rate": x.get("nightly_rate", ""),
                                 "Country": x.get("country", "")})
            return rows, subjects
        raise HTTPException(404, f"report {name!r} not found")

    @app.get("/ccx/service/customreport2/{t}/{owner}/{report}")
    def raas(t: str, owner: str, report: str, request: Request,
             p: Principal = Depends(principal)) -> Response:
        check_tenant(t)
        prompts = {k: v for k, v in request.query_params.items() if k != "format"}
        rows, subjects = _report_rows(report, p, prompts)
        log(p, f"raas.{report}", subjects, owner=owner, rows=len(rows),
            prompts=sorted(prompts))
        fmt = request.query_params.get("format", "json")
        if fmt == "csv":
            buf = io.StringIO()
            if rows:
                w = csv.DictWriter(buf, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
            return PlainTextResponse(buf.getvalue(), media_type="text/csv")
        if fmt != "json":
            raise HTTPException(400, "format must be json or csv")
        return JSONResponse({"Report_Entry": rows})

    # --- SOAP ------------------------------------------------------------------------------------
    @app.post(f"/ccx/service/{{t}}/Human_Resources/{WWS_VERSION}")
    async def soap(t: str, request: Request, p: Principal = Depends(principal)) -> Response:
        check_tenant(t)
        try:
            root = SafeET.fromstring(await request.body())
        except Exception as e:  # includes defusedxml's DTD / entity refusals
            return _soap_fault("validationError", f"Malformed or unsafe XML: {type(e).__name__}")
        req = root.find(f"{{{SOAPENV}}}Body/{{{BSVC}}}Get_Workers_Request")
        if req is None:
            return _soap_fault("validationError", "Only Get_Workers_Request is supported")
        try:
            p.require("hr.directory.read")
        except ScopeError as e:
            return _soap_fault("authorizationError", str(e))
        rg = req.find(f"{{{BSVC}}}Response_Group")
        want_comp = _flag(rg, "Include_Compensation")
        want_personal = _flag(rg, "Include_Personal_Information")
        if want_comp and "hr.comp.read" not in p.scopes:
            return _soap_fault("authorizationError",
                               "Include_Compensation requires scope hr.comp.read")
        ids = [e.text.strip() for e in req.iterfind(
            f"{{{BSVC}}}Request_References/{{{BSVC}}}Worker_Reference/{{{BSVC}}}ID")
            if e.get(f"{{{BSVC}}}type") == "Employee_ID" and e.text]
        unknown = [i for i in ids if i not in data.workers]
        if unknown:
            return _soap_fault("validationError", f"Invalid ID value: {unknown[0]}")
        rf = req.find(f"{{{BSVC}}}Response_Filter")
        try:
            page = int(rf.findtext(f"{{{BSVC}}}Page", "1")) if rf is not None else 1
            count = int(rf.findtext(f"{{{BSVC}}}Count", "100")) if rf is not None else 100
        except ValueError:
            return _soap_fault("validationError", "Page and Count must be integers")
        count = max(1, min(count, MAX_PAGE))
        pool = ids or list(data.workers)
        total_pages = max(1, math.ceil(len(pool) / count))
        chunk = pool[(page - 1) * count: page * count]
        acc = Access(data, p)

        env = ET.Element(f"{{{SOAPENV}}}Envelope")
        resp = _sub(ET.SubElement(env, f"{{{SOAPENV}}}Body"), "Get_Workers_Response",
                    version=WWS_VERSION)
        filt = _sub(resp, "Response_Filter")
        _sub(filt, "Page", page)
        _sub(filt, "Count", count)
        res = _sub(resp, "Response_Results")
        for tag, val in (("Total_Results", len(pool)), ("Total_Pages", total_pages),
                         ("Page_Results", len(chunk)), ("Page", page)):
            _sub(res, tag, val)
        rd = _sub(resp, "Response_Data")
        released: set[str] = set()
        for wid in chunk:
            w = data.workers[wid]
            groups = acc.groups_for(wid)
            worker = _sub(rd, "Worker")
            _sub(_sub(worker, "Worker_Reference"), "ID", wid, type="Employee_ID")
            wd = _sub(worker, "Worker_Data")
            _sub(wd, "Worker_ID", wid)
            pd = _sub(wd, "Personal_Data")
            nd = _sub(_sub(_sub(pd, "Name_Data"), "Legal_Name_Data"), "Name_Detail_Data")
            _sub(nd, "First_Name", w["legal_name"]["first"])
            _sub(nd, "Last_Name", w["legal_name"]["last"])
            if want_personal and "personal" in groups:
                _sub(pd, "Birth_Date", w["date_of_birth"])
                _sub(pd, "Email_Address", w["personal_email"], usage="HOME")
                released.add("personal")
            ej = _sub(_sub(wd, "Employment_Data"), "Worker_Job_Data")
            pos = _sub(ej, "Position_Data")
            _sub(pos, "Position_ID", w["position_id"])
            _sub(pos, "Business_Title", w["job_title"])
            _sub(pos, "Job_Level", w["job_level"])
            _sub(pos, "Manager_ID", w["manager_id"] or "")
            _sub(pos, "Cost_Center", w["cost_center"])
            _sub(pos, "Location", w["office"])
            if want_comp and "compensation" in groups:
                c = w["compensation"]
                cd = _sub(wd, "Compensation_Data")
                _sub(cd, "Total_Base_Pay", c["base_salary"])
                _sub(cd, "Currency_Reference", c["currency"])
                _sub(cd, "Pay_Range_Minimum", c["band"]["min"])
                _sub(cd, "Pay_Range_Midpoint", c["band"]["mid"])
                _sub(cd, "Pay_Range_Maximum", c["band"]["max"])
                _sub(cd, "Compa_Ratio", c["compa_ratio"])
                released.add("compensation")
        log(p, "soap.Get_Workers", chunk, page=page, groups=sorted({"directory"} | released))
        return Response(ET.tostring(env, xml_declaration=True, encoding="utf-8"),
                        media_type="text/xml; charset=utf-8")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True, "tenant": tenant, "workers": len(data.workers)}

    return app
