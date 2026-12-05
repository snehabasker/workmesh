"""Tenant connector: what an integration (or an agent's tool layer) uses to reach the HCM.

It speaks all three surfaces and hides their differences behind plain dicts:
REST for single records and the one write, RaaS for bulk / tabular reads (one call instead of
N), SOAP `Get_Workers` when you need the full worker document with response groups.

Production behaviours a demo client usually skips:
* 401 -> get a fresh token once and retry (token expired mid-run);
* 429 -> honour `Retry-After` (capped);
* 502 / 503 / 504 / connection errors -> exponential backoff with full jitter;
* 403 -> `Forbidden` carrying the missing scope (the agent turns this into auth-required);
* 404 -> `NotFound` (the tenant does not reveal whether a hidden record exists);
* SOAP faults -> `SoapFault` with the fault code;
* paging iterators for REST and SOAP.
"""

from __future__ import annotations

import asyncio
import csv
import io
import random
import re
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from typing import Any, Protocol

import httpx
from defusedxml import ElementTree as SafeET

BSVC = "urn:com.workday/bsvc"
SOAPENV = "http://schemas.xmlsoap.org/soap/envelope/"
WWS_VERSION = "v45.0"
RETRY_STATUS = {502, 503, 504}


class TokenProvider(Protocol):
    async def token(self) -> str: ...
    async def refresh(self) -> str: ...


class TenantError(Exception):
    pass


class Forbidden(TenantError):
    def __init__(self, scope: str, message: str) -> None:
        super().__init__(message)
        self.scope = scope


class NotFound(TenantError):
    pass


class Conflict(TenantError):
    pass


class SoapFault(TenantError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _q(tag: str) -> str:
    return f"{{{BSVC}}}{tag}"


def get_workers_envelope(ids: Iterable[str] = (), page: int = 1, count: int = 100,
                         include_comp: bool = False, include_personal: bool = False) -> bytes:
    env = ET.Element(f"{{{SOAPENV}}}Envelope")
    req = ET.SubElement(ET.SubElement(env, f"{{{SOAPENV}}}Body"), _q("Get_Workers_Request"),
                        {_q("version"): WWS_VERSION})
    ids = list(ids)
    if ids:
        refs = ET.SubElement(req, _q("Request_References"))
        for i in ids:
            ref = ET.SubElement(refs, _q("Worker_Reference"))
            ET.SubElement(ref, _q("ID"), {_q("type"): "Employee_ID"}).text = i
    rf = ET.SubElement(req, _q("Response_Filter"))
    ET.SubElement(rf, _q("Page")).text = str(page)
    ET.SubElement(rf, _q("Count")).text = str(count)
    rg = ET.SubElement(req, _q("Response_Group"))
    ET.SubElement(rg, _q("Include_Personal_Information")).text = str(include_personal).lower()
    ET.SubElement(rg, _q("Include_Compensation")).text = str(include_comp).lower()
    return ET.tostring(env, xml_declaration=True, encoding="utf-8")


def parse_get_workers(xml: bytes) -> tuple[list[dict], int]:
    root = SafeET.fromstring(xml)
    fault = root.find(f"{{{SOAPENV}}}Body/{{{SOAPENV}}}Fault")
    if fault is not None:
        raise SoapFault(fault.findtext("faultcode", ""), fault.findtext("faultstring", ""))
    resp = root.find(f"{{{SOAPENV}}}Body/{_q('Get_Workers_Response')}")
    if resp is None:
        raise TenantError("not a Get_Workers_Response")
    pages = int(resp.findtext(f"{_q('Response_Results')}/{_q('Total_Pages')}", "1"))
    out = []
    for w in resp.iterfind(f"{_q('Response_Data')}/{_q('Worker')}"):
        wd = w.find(_q("Worker_Data"))
        nd = f"{_q('Personal_Data')}/{_q('Name_Data')}/{_q('Legal_Name_Data')}/" \
             f"{_q('Name_Detail_Data')}"
        pos = f"{_q('Employment_Data')}/{_q('Worker_Job_Data')}/{_q('Position_Data')}"
        row: dict[str, Any] = {
            "id": wd.findtext(_q("Worker_ID")),
            "first_name": wd.findtext(f"{nd}/{_q('First_Name')}"),
            "last_name": wd.findtext(f"{nd}/{_q('Last_Name')}"),
            "position_id": wd.findtext(f"{pos}/{_q('Position_ID')}"),
            "job_title": wd.findtext(f"{pos}/{_q('Business_Title')}"),
            "job_level": int(wd.findtext(f"{pos}/{_q('Job_Level')}") or 0),
            "manager_id": wd.findtext(f"{pos}/{_q('Manager_ID')}") or None,
            "cost_center": wd.findtext(f"{pos}/{_q('Cost_Center')}"),
            "office": wd.findtext(f"{pos}/{_q('Location')}"),
        }
        cd = wd.find(_q("Compensation_Data"))
        if cd is not None:
            row["compensation"] = {
                "base_salary": float(cd.findtext(_q("Total_Base_Pay"))),
                "currency": cd.findtext(_q("Currency_Reference")),
                "band": {k: float(cd.findtext(_q(f"Pay_Range_{t}")))
                         for k, t in (("min", "Minimum"), ("mid", "Midpoint"),
                                      ("max", "Maximum"))},
                "compa_ratio": float(cd.findtext(_q("Compa_Ratio"))),
            }
        out.append(row)
    return out, pages


class TenantConnector:
    def __init__(self, base_url: str, tenant: str, http: httpx.AsyncClient,
                 tokens: TokenProvider, *, max_retries: int = 4, backoff_s: float = 0.2,
                 max_wait_s: float = 10.0,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
                 rng: random.Random | None = None, report_owner: str = "ISU_WorkMesh") -> None:
        self.base, self.tenant, self.http, self.tokens = base_url.rstrip("/"), tenant, http, tokens
        self.max_retries, self.backoff_s, self.max_wait_s = max_retries, backoff_s, max_wait_s
        self.sleep, self.rng, self.owner = sleep, rng or random.Random(), report_owner
        self.calls: list[str] = []  # surface + path per request, for traces and tests

    # --- transport -------------------------------------------------------------------------------
    async def _request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        refreshed = False
        attempt = 0
        base_headers = kw.pop("headers", {})
        while True:
            token = await self.tokens.token()
            headers = {**base_headers, "Authorization": f"Bearer {token}"}
            try:
                r = await self.http.request(method, self.base + path, headers=headers, **kw)
            except httpx.TransportError:
                if attempt >= self.max_retries:
                    raise
                attempt += 1
                await self.sleep(self._backoff(attempt))
                continue
            self.calls.append(f"{method} {path.split('?')[0]}")
            if r.status_code == 401 and not refreshed:
                refreshed = True
                await self.tokens.refresh()
                continue
            if r.status_code == 429 and attempt < self.max_retries:
                attempt += 1
                retry_after = float(r.headers.get("Retry-After", "1") or 1)
                await self.sleep(min(retry_after, self.max_wait_s))
                continue
            if r.status_code in RETRY_STATUS and attempt < self.max_retries:
                attempt += 1
                await self.sleep(self._backoff(attempt))
                continue
            return self._raise_for(r)

    def _backoff(self, attempt: int) -> float:
        return self.rng.uniform(0, min(self.max_wait_s, self.backoff_s * 2 ** attempt))

    @staticmethod
    def _raise_for(r: httpx.Response) -> httpx.Response:
        if r.status_code == 403:
            m = re.search(r'scope="([^"]+)"', r.headers.get("WWW-Authenticate", ""))
            raise Forbidden(m.group(1) if m else "", r.text)
        if r.status_code == 404:
            raise NotFound(r.json().get("detail", "not found"))
        if r.status_code == 409:
            raise Conflict(r.json().get("detail", "conflict"))
        if r.status_code == 500 and "xml" in r.headers.get("content-type", ""):
            parse_get_workers(r.content)  # raises SoapFault
        if r.status_code >= 400:
            raise TenantError(f"{r.status_code}: {r.text[:200]}")
        return r

    def _rest(self, path: str) -> str:
        return f"/ccx/api/v1/{self.tenant}{path}"

    # --- REST ------------------------------------------------------------------------------------
    async def worker(self, wid: str = "me") -> dict:
        return (await self._request("GET", self._rest(f"/workers/{wid}"))).json()

    async def search_workers(self, text: str, limit: int = 10) -> list[dict]:
        r = await self._request("GET", self._rest("/workers"),
                                params={"search": text, "limit": limit})
        return r.json()["data"]

    async def iter_workers(self, page_size: int = 100) -> AsyncIterator[dict]:
        offset = 0
        while True:
            body = (await self._request("GET", self._rest("/workers"),
                                        params={"limit": page_size, "offset": offset})).json()
            for w in body["data"]:
                yield w
            offset += len(body["data"])
            if not body["data"] or offset >= body["total"]:
                return

    async def direct_reports(self, wid: str = "me") -> list[dict]:
        return (await self._request("GET", self._rest(f"/workers/{wid}/directReports"))
                ).json()["data"]

    async def expense_reports(self, **filters: str) -> list[dict]:
        return (await self._request("GET", self._rest("/expenseReports"),
                                    params=filters)).json()["data"]

    async def expense_report(self, rid: str) -> dict:
        return (await self._request("GET", self._rest(f"/expenseReports/{rid}"))).json()

    async def expense_policy(self) -> dict:
        return (await self._request("GET", self._rest("/expensePolicy"))).json()

    async def approve(self, rid: str, confirmation_ref: str) -> dict:
        return (await self._request("POST", self._rest(f"/expenseReports/{rid}/approve"),
                                    json={"confirmation_ref": confirmation_ref})).json()

    # --- RaaS ------------------------------------------------------------------------------------
    async def raas(self, report: str, fmt: str = "json", **prompts: str) -> list[dict]:
        r = await self._request(
            "GET", f"/ccx/service/customreport2/{self.tenant}/{self.owner}/{report}",
            params={**prompts, "format": fmt})
        if fmt == "csv":
            return list(csv.DictReader(io.StringIO(r.text)))
        return r.json()["Report_Entry"]

    # --- SOAP ------------------------------------------------------------------------------------
    async def soap_get_workers(self, ids: Iterable[str] = (), page: int = 1, count: int = 100,
                               include_comp: bool = False,
                               include_personal: bool = False) -> tuple[list[dict], int]:
        r = await self._request(
            "POST", f"/ccx/service/{self.tenant}/Human_Resources/{WWS_VERSION}",
            content=get_workers_envelope(ids, page, count, include_comp, include_personal),
            headers={"Content-Type": "text/xml; charset=utf-8",
                     "SOAPAction": "Get_Workers"})
        return parse_get_workers(r.content)

    async def iter_soap_workers(self, count: int = 100, **kw: bool) -> AsyncIterator[dict]:
        page, pages = 1, 1
        while page <= pages:
            rows, pages = await self.soap_get_workers(page=page, count=count, **kw)
            for row in rows:
                yield row
            page += 1
