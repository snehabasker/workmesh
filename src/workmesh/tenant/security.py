"""Who may see what in the tenant: roles, row-level access and field-level access.

Modelled on how HCM systems actually secure data (security groups + field-level policies),
reduced to rules that fit on one screen:

* rows   - everyone sees the directory; time off and pay only for yourself, the people you
           manage (any depth) or as an HR partner; expense reports you submitted, approve or
           whose submitter you manage, or everything as Finance.
* fields - grouped by classification. `personal` (birth date, home address, private contact) and
           `sensitive` (national ID, bank account) are never released to a *delegated* token:
           no agent job needs them, so no agent gets them, even if the user could see them
           directly (data minimisation, GDPR art. 5(1)(c)).
* scopes - the token must carry the scope for the field group as well.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property

from workmesh.auth.verify import Principal

FIELD_GROUPS: dict[str, tuple[str, ...]] = {
    "directory": ("id", "preferred_name", "legal_name", "job_title", "job_level", "department",
                  "cost_center", "office", "country", "manager_id", "work_email", "status",
                  "hire_date", "position_id", "fte"),
    "personal": ("date_of_birth", "phone", "personal_email", "home_address"),
    "sensitive": ("national_id", "bank_account"),
    "compensation": ("compensation",),
    "time_off": ("time_off",),
}
# GDPR-oriented classification of every field group (used by pii.minimize and the docs).
CLASSIFICATION = {"directory": "internal", "personal": "personal",
                  "sensitive": "restricted", "compensation": "confidential",
                  "time_off": "personal"}
GROUP_SCOPE = {"directory": "hr.directory.read", "compensation": "hr.comp.read",
               "time_off": "timeoff.read"}


class TenantData:
    """The tenant's records with indexes; ground truth is stripped on load."""

    def __init__(self, dataset: dict) -> None:
        self.meta = dataset["meta"]
        self.workers: dict[str, dict] = {w["id"]: w for w in dataset["workers"]}
        self.positions = dataset["positions"]
        self.cost_centers = {c["id"]: c for c in dataset["cost_centers"]}
        self.reports: dict[str, dict] = {r["id"]: r for r in dataset["expense_reports"]}
        self.policy = dataset["expense_policy"]
        self.reports_of: dict[str, list[str]] = {}
        for w in self.workers.values():
            if w["manager_id"]:
                self.reports_of.setdefault(w["manager_id"], []).append(w["id"])

    def org_below(self, manager_id: str) -> list[str]:
        """Everyone under a manager, any depth (breadth-first, stable order)."""
        out, queue = [], list(self.reports_of.get(manager_id, []))
        while queue:
            wid = queue.pop(0)
            out.append(wid)
            queue.extend(self.reports_of.get(wid, []))
        return out

    def roles(self, user: str) -> set[str]:
        w = self.workers.get(user)
        if w is None:
            return set()
        roles = {"employee"}
        if user in self.reports_of:
            roles.add("manager")
        if w["department"] == "HR" and w["job_level"] >= 4:
            roles.add("hr_partner")
        if w["department"] == "FIN":
            roles.add("finance")
        return roles

    def entitlements(self, user: str) -> set[str]:
        """Scopes a user may consent to at all (consent can only narrow these)."""
        roles = self.roles(user)
        if not roles:
            return set()
        scopes = {"hr.directory.read", "timeoff.read", "expenses.read"}
        if roles & {"manager", "hr_partner"}:
            scopes.add("hr.comp.read")
        if "manager" in roles:
            scopes.add("expenses.approve")
        return scopes

    def display_name(self, wid: str) -> str:
        w = self.workers[wid]
        return f"{w['preferred_name']} {w['legal_name']['last']}"


@dataclass
class Access:
    """Access decisions for one principal against one tenant."""

    data: TenantData
    p: Principal

    @cached_property
    def roles(self) -> set[str]:
        return set() if self.p.is_service else self.data.roles(self.p.sub)

    @cached_property
    def managed(self) -> frozenset[str]:
        return frozenset() if self.p.is_service else frozenset(self.data.org_below(self.p.sub))

    def _related(self, wid: str) -> bool:
        return wid == self.p.sub or wid in self.managed or "hr_partner" in self.roles

    def groups_for(self, wid: str) -> set[str]:
        """Field groups this principal may read for worker `wid`."""
        groups = {"directory"} if "hr.directory.read" in self.p.scopes else set()
        if self.p.is_service:
            return groups
        if "hr.comp.read" in self.p.scopes and self._related(wid):
            groups.add("compensation")
        if "timeoff.read" in self.p.scopes and self._related(wid):
            groups.add("time_off")
        if not self.p.delegated and "hr.directory.read" in self.p.scopes:
            if wid == self.p.sub or "hr_partner" in self.roles:
                groups.add("personal")
            if wid == self.p.sub:
                groups.add("sensitive")
        return groups

    def project(self, w: dict, groups: set[str]) -> dict:
        out: dict = {}
        for g in ("directory", "personal", "sensitive", "compensation", "time_off"):
            if g in groups:
                out.update({f: w[f] for f in FIELD_GROUPS[g] if f in w})
        return out

    def can_see_report(self, r: dict) -> bool:
        if "expenses.read" not in self.p.scopes or self.p.is_service:
            return False
        return (r["worker_id"] == self.p.sub or r["approver_id"] == self.p.sub
                or r["worker_id"] in self.managed or "finance" in self.roles)

    def can_approve(self, r: dict) -> bool:
        return ("expenses.approve" in self.p.scopes and r["approver_id"] == self.p.sub
                and r["status"] == "Submitted")
