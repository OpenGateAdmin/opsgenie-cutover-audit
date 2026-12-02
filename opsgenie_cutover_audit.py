#!/usr/bin/env python3
"""
opsgenie-cutover-audit -- a read-only pre-migration audit for Opsgenie accounts.

Opsgenie reaches end of support on April 5, 2027. Atlassian auto-syncs almost all
configuration to Jira Service Management (JSM) Operations, so this script focuses on
what does NOT move by itself: heartbeat ping auth, chat integrations, Opsgenie phone
numbers, actions and incident rules, config API callers, and the broken routing,
escalations and schedules that would sync across still broken. Run it with a
READ-ONLY API key. It also picks the critical paths to prove end to end before cutover,
and notes what to repoint if you leave Atlassian instead.

Safety: this program only ever issues HTTP GET requests to the Opsgenie API host
you select. That is enforced in code (see OpsgenieClient). It never creates,
edits or deletes anything, and it sends data nowhere else.

Standard library only. Python 3.9+.

Author: Stephen Ternes / AspectIQ (https://aspectiqops.com)
License: MIT
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

__version__ = "0.2.0"

EOS_DATE = dt.date(2027, 4, 5)
US_API = "https://api.opsgenie.com"
EU_API = "https://api.eu.opsgenie.com"
DEFAULT_OUTPUT = "opsgenie-cutover-audit.md"
DEFAULT_JSON = "opsgenie-cutover-audit.json"
SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_ROWS = 50

CONFIG_API_RETIREMENT = "April 2027"

FOOTER = (
    "Next step: prove each critical path end to end with a synthetic alert before cutover.\n"
    "\n"
    "- Free Opsgenie Readiness Check: https://aspectiqops.com/readiness-check\n"
    "- Independent Cutover Check: https://aspectiqops.com/cutover-check"
)

SOURCES = [
    ("Office hours: Opsgenie migration to JSM Operations (Oct 28 Q&A), Atlassian Community",
     "https://community.atlassian.com/forums/discussion/3317045/office-hours-opsgenie-migration-to-jsm-operations-oct-28-q-a"),
    ("Good news for the future of api.opsgenie.com and api.eu.opsgenie.com, Atlassian Community",
     "https://community.atlassian.com/forums/discussion/3313548/good-news-for-the-future-of-api-opsgenie-com-and-api-eu-opsgenie-com"),
    ("Heartbeat ping through integration API (JSDCLOUD-18241), Atlassian Community",
     "https://community.atlassian.com/forums/discussion/3283010/heartbeat-ping-through-integration-api"),
]

CHECK_NAMES = {
    1: "Heartbeats: ping authentication",
    2: "Chat integrations",
    3: "Incoming call routing (Opsgenie phone numbers)",
    4: "Actions, incident rules and outgoing integrations",
    5: "Alert intake and integration hygiene",
    6: "Team routing rules",
    7: "Escalations",
    8: "Schedules and on-call coverage",
    9: "Users, contact methods and sign-in",
    10: "Config API consumers (retire %s)" % CONFIG_API_RETIREMENT,
    11: "Configuration that auto-syncs to JSM",
}


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class ReadOnlyViolation(RuntimeError):
    """Raised if anything attempts a non-GET request or a request to another host."""


class EndpointUnavailable(Exception):
    """An endpoint could not be read with this key (permissions, plan, 404, network)."""

    def __init__(self, path: str, reason: str, status: Optional[int] = None):
        super().__init__("%s: %s" % (path, reason))
        self.path = path
        self.reason = reason
        self.status = status


class AuthError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Read-only HTTP client
# --------------------------------------------------------------------------- #


class _GetOnlyRequest(urllib.request.Request):
    """A urllib Request that can only ever be a body-less GET."""

    def __init__(self, url: str, headers: Dict[str, str]):
        super().__init__(url, data=None, headers=headers, method="GET")

    def get_method(self) -> str:
        return "GET"

    @property  # type: ignore[override]
    def data(self):
        return None

    @data.setter
    def data(self, value):
        if value is not None:
            raise ReadOnlyViolation("Refusing to attach a request body: this tool is read-only.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects, so the API key header can't be forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _reason_for(status: int) -> str:
    hints = {
        401: "HTTP 401 - API key rejected",
        402: "HTTP 402 - not available on this Opsgenie plan",
        403: "HTTP 403 - key lacks access to this endpoint (it may need the "
        "'Configuration access' right; verify in your account)",
        404: "HTTP 404 - endpoint or object not found",
        405: "HTTP 405 - method not allowed",
        422: "HTTP 422 - request rejected",
    }
    return hints.get(status, "HTTP %d" % status)


class OpsgenieClient:
    """Minimal Opsgenie REST client. GET only, single host, no redirects."""

    ALLOWED_METHODS = frozenset({"GET"})

    def __init__(
        self,
        api_key: str,
        eu: bool = False,
        timeout: float = 30.0,
        max_retries: int = 6,
        sleep: Callable[[float], None] = time.sleep,
        opener: Any = None,
        log: Callable[[str], None] = lambda m: None,
    ):
        if not api_key:
            raise AuthError("No API key provided.")
        self.base = EU_API if eu else US_API
        self.host = urllib.parse.urlparse(self.base).netloc
        self._key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep
        self._opener = opener or urllib.request.build_opener(_NoRedirect())
        self._log = log
        self.request_count = 0

    # The single choke point for all network I/O.
    def _request(self, method: str, url: str) -> Any:
        if method.upper() not in self.ALLOWED_METHODS:
            raise ReadOnlyViolation("Refusing %s %s: this tool only performs GET requests." % (method, url))
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != self.host:
            raise ReadOnlyViolation("Refusing request to %r: only %s is allowed." % (url, self.host))
        headers = {
            "Authorization": "GenieKey " + self._key,
            "Accept": "application/json",
            "User-Agent": "opsgenie-cutover-audit/" + __version__,
        }
        path = parsed.path
        attempt = 0
        while True:
            req = _GetOnlyRequest(url, headers)
            if req.get_method() != "GET" or req.data is not None:  # belt and braces
                raise ReadOnlyViolation("Non-GET request constructed; aborting.")
            self.request_count += 1
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                return json.loads(raw.decode("utf-8")) if raw else {}
            except urllib.error.HTTPError as exc:
                status = exc.code
                retryable = status == 429 or 500 <= status < 600
                if retryable and attempt < self.max_retries:
                    wait = self._retry_after(exc, attempt)
                    self._log("  %s returned HTTP %d, backing off %.1fs" % (path, status, wait))
                    self._sleep(wait)
                    attempt += 1
                    continue
                if 300 <= status < 400:
                    raise EndpointUnavailable(path, "HTTP %d redirect (not followed)" % status, status)
                raise EndpointUnavailable(path, _reason_for(status), status)
            except urllib.error.URLError as exc:
                if attempt < 2:
                    self._sleep(2.0 * (attempt + 1))
                    attempt += 1
                    continue
                raise EndpointUnavailable(path, "network error: %s" % getattr(exc, "reason", exc))
            except ValueError:
                raise EndpointUnavailable(path, "response was not valid JSON")

    @staticmethod
    def _retry_after(exc: urllib.error.HTTPError, attempt: int) -> float:
        value = None
        try:
            value = exc.headers.get("Retry-After") if exc.headers is not None else None
        except Exception:  # pragma: no cover - defensive
            value = None
        if value:
            try:
                return max(0.0, min(120.0, float(value)))
            except ValueError:
                pass
        return float(min(60, 2 ** attempt))

    def url(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return url

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return self._request("GET", self.url(path, params))

    def get_data(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return (self.get(path, params) or {}).get("data")

    def get_all(self, path: str, params: Optional[Dict[str, Any]] = None, data_key: Optional[str] = None) -> List[Any]:
        """Fetch a list endpoint, following Opsgenie's `paging.next` links."""
        url = self.url(path, params)
        items: List[Any] = []
        seen: Set[str] = set()
        for _ in range(1000):
            seen.add(url)
            body = self._request("GET", url) or {}
            data = body.get("data")
            if isinstance(data, dict):
                data = data.get(data_key, []) if data_key else [data]
            items.extend(data or [])
            nxt = (body.get("paging") or {}).get("next")
            if not nxt or nxt in seen:
                break
            url = nxt  # host is re-validated by _request
        return items


# --------------------------------------------------------------------------- #
# Snapshot collection
# --------------------------------------------------------------------------- #


class NotChecked:
    def __init__(self):
        self._entries: Dict[str, Dict[str, Any]] = {}

    def add(self, area: str, reason: str) -> None:
        e = self._entries.setdefault(area, {"area": area, "reasons": {}, "count": 0})
        e["count"] += 1
        e["reasons"][reason] = e["reasons"].get(reason, 0) + 1

    def as_list(self) -> List[Dict[str, Any]]:
        out = []
        for e in self._entries.values():
            reasons = "; ".join(
                r if n == 1 else "%s (x%d)" % (r, n) for r, n in sorted(e["reasons"].items())
            )
            out.append({"area": e["area"], "reason": reasons, "count": e["count"]})
        return out


def empty_snapshot() -> Dict[str, Any]:
    """None means 'not read'; checks skip anything that is None instead of guessing."""
    return {
        "meta": {},
        "heartbeats": None,
        "integrations": None,
        "integration_actions": {},
        "teams": None,
        "routing_rules": {},
        "escalations": None,
        "schedules": None,
        "timelines": {},
        "users": None,
        "notification_rules": {},
        "contacts": {},
        "services": None,
        "service_incident_rules": {},
        "maintenance": None,
        "alert_policies": None,
        "notification_policies": None,
        "not_checked": [],
    }


def _q(value: Any) -> str:
    return urllib.parse.quote(str(value), safe="")


def collect_live(
    client: Any,
    now: dt.datetime,
    days: int = 14,
    user_details: bool = True,
    log: Callable[[str], None] = lambda m: None,
) -> Dict[str, Any]:
    """Read everything the checks need. Any endpoint that fails is recorded as not checked."""
    snap = empty_snapshot()
    nc = NotChecked()

    def fetch(area: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except EndpointUnavailable as exc:
            nc.add(area, exc.reason)
            return None

    log("Reading teams ...")
    try:
        snap["teams"] = client.get_all("/v2/teams")
    except EndpointUnavailable as exc:
        if exc.status == 401:
            raise AuthError(
                "The Opsgenie API rejected the key (HTTP 401). Check OPSGENIE_API_KEY, "
                "and use --eu if your account is hosted in the EU region."
            )
        nc.add("Teams", exc.reason)

    log("Reading heartbeats, integrations, escalations, schedules ...")
    snap["heartbeats"] = fetch("Heartbeats", lambda: client.get_all("/v2/heartbeats", data_key="heartbeats"))
    snap["integrations"] = fetch("Integrations", lambda: client.get_all("/v2/integrations"))
    snap["escalations"] = fetch("Escalations", lambda: client.get_all("/v2/escalations"))
    snap["schedules"] = fetch("Schedules", lambda: client.get_all("/v2/schedules", {"expand": "rotation"}))
    log("Reading users, services, maintenance, policies ...")
    snap["users"] = fetch("Users", lambda: client.get_all("/v2/users", {"limit": 100}))
    snap["services"] = fetch("Services", lambda: client.get_all("/v1/services", {"limit": 100}))
    snap["maintenance"] = fetch(
        "Maintenance windows", lambda: client.get_all("/v1/maintenance", {"type": "non-expired"})
    )

    alert_policies = fetch("Alert policies (global)", lambda: client.get_all("/v2/policies/alert"))
    if alert_policies is not None:
        for p in alert_policies:
            p.setdefault("_scope", "global")
    notification_policies: Optional[List[Dict[str, Any]]] = None

    teams = snap["teams"] or []
    if teams:
        log("Reading routing rules and team policies for %d teams ..." % len(teams))
        notification_policies = []
        np_ok = False
        for t in teams:
            tid = t.get("id")
            rules = fetch("Team routing rules", lambda: client.get_all("/v2/teams/%s/routing-rules" % _q(tid)))
            if rules is not None:
                snap["routing_rules"][tid] = rules
            tap = fetch("Alert policies (team)", lambda: client.get_all("/v2/policies/alert", {"teamId": tid}))
            if tap is not None:
                if alert_policies is None:
                    alert_policies = []
                known = {p.get("id") for p in alert_policies}
                for p in tap:
                    if p.get("id") not in known:
                        p["_scope"] = t.get("name") or tid
                        alert_policies.append(p)
            tnp = fetch(
                "Notification policies", lambda: client.get_all("/v2/policies/notification", {"teamId": tid})
            )
            if tnp is not None:
                np_ok = True
                for p in tnp:
                    p["_scope"] = t.get("name") or tid
                    notification_policies.append(p)
        if not np_ok:
            notification_policies = None
    snap["alert_policies"] = alert_policies
    snap["notification_policies"] = notification_policies

    for s in snap["schedules"] or []:
        if "rotations" not in s:
            rot = fetch(
                "Schedule rotations", lambda: client.get_all("/v2/schedules/%s/rotations" % _q(s.get("id")))
            )
            if rot is not None:
                s["rotations"] = rot

    sched_list = snap["schedules"] or []
    if sched_list:
        log("Reading %d-day timelines for %d schedules ..." % (days, len(sched_list)))
    for s in sched_list:
        if schedule_empty_reason(s, now):
            continue
        params = {"interval": days, "intervalUnit": "days", "date": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
        tl = fetch(
            "Schedule timelines",
            lambda: client.get_data("/v2/schedules/%s/timeline" % _q(s.get("id")), params),
        )
        if tl is not None:
            snap["timelines"][s.get("id")] = tl

    for i in snap["integrations"] or []:
        if i.get("enabled") is False or integration_kind(i) != "API intake" or "allowConfigurationAccess" in i:
            continue
        try:
            detail = client.get_data("/v2/integrations/%s" % _q(i.get("id")))
        except EndpointUnavailable as exc:
            nc.add("Integration details (configuration access)", exc.reason)
            detail = None
        if isinstance(detail, dict):
            for k in ("allowConfigurationAccess", "allowReadAccess", "allowWriteAccess", "allowDeleteAccess"):
                if k in detail:
                    i[k] = detail[k]

    for i in snap["integrations"] or []:
        if not i.get("enabled"):
            continue
        acts = None
        try:
            acts = client.get_data("/v2/integrations/%s/actions" % _q(i.get("id")))
        except EndpointUnavailable as exc:
            # Many integration types have no actions endpoint; only report permission problems.
            if exc.status in (401, 403):
                nc.add("Integration actions/filters", exc.reason)
        if acts is not None:
            snap["integration_actions"][i.get("id")] = acts

    for svc in snap["services"] or []:
        ir = fetch(
            "Service incident rules",
            lambda: client.get_all("/v1/services/%s/incident-rules" % _q(svc.get("id"))),
        )
        if ir is not None:
            snap["service_incident_rules"][svc.get("id")] = ir

    users = snap["users"] or []
    if users and user_details:
        log("Reading notification rules and contacts for %d users ..." % len(users))
        for u in users:
            uid = u.get("id")
            rules = fetch(
                "User notification rules", lambda: client.get_all("/v2/users/%s/notification-rules" % _q(uid))
            )
            if rules is not None:
                for r in rules:
                    if r.get("enabled", True) and r.get("actionType") == "create-alert" and "steps" not in r:
                        steps = fetch(
                            "Notification rule steps",
                            lambda: client.get_all(
                                "/v2/users/%s/notification-rules/%s/steps" % (_q(uid), _q(r.get("id")))
                            ),
                        )
                        if steps is not None:
                            r["steps"] = steps
                snap["notification_rules"][uid] = rules
            contacts = fetch("User contacts", lambda: client.get_all("/v2/users/%s/contacts" % _q(uid)))
            if contacts is not None:
                snap["contacts"][uid] = contacts
    elif users:
        nc.add("User notification rules", "skipped (--skip-user-details)")

    snap["not_checked"] = nc.as_list()
    snap["meta"]["requests"] = getattr(client, "request_count", None)
    return snap


# --------------------------------------------------------------------------- #
# Findings model and helpers
# --------------------------------------------------------------------------- #


@dataclass
class Finding:
    check: int
    severity: str
    title: str
    explanation: str
    columns: List[str] = field(default_factory=list)
    rows: List[List[str]] = field(default_factory=list)
    label: Optional[str] = None  # e.g. "manual work", "verify in your account", "auto-syncs to JSM"

    @property
    def check_name(self) -> str:
        return CHECK_NAMES.get(self.check, "Other")

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["check_name"] = self.check_name
        d["count"] = len(self.rows)
        return d


def parse_time(value: Any) -> Optional[dt.datetime]:
    if not value or not isinstance(value, str):
        return None
    s = value.strip().replace("Z", "+00:00")
    # Normalise fractional seconds to 6 digits for fromisoformat on Python 3.9/3.10.
    if "." in s:
        head, _, rest = s.partition(".")
        frac, tz = rest, ""
        for idx, ch in enumerate(rest):
            if not ch.isdigit():
                frac, tz = rest[:idx], rest[idx:]
                break
        s = head + "." + frac[:6].ljust(6, "0") + tz
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc)


def _index(items: Optional[Iterable[Dict[str, Any]]], *keys: str) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for it in items or []:
        for k in keys:
            v = it.get(k)
            if v:
                out[str(v).lower()] = it
    return out


def _lookup(index: Dict[str, Dict[str, Any]], ref: Dict[str, Any], *keys: str) -> Optional[Dict[str, Any]]:
    for k in keys:
        v = (ref or {}).get(k)
        if v and str(v).lower() in index:
            return index[str(v).lower()]
    return None


def _ref_label(ref: Optional[Dict[str, Any]]) -> str:
    ref = ref or {}
    return str(ref.get("name") or ref.get("username") or ref.get("id") or "(unnamed)")


def _team_name(snap: Dict[str, Any], team_id: Any) -> str:
    for t in snap.get("teams") or []:
        if t.get("id") == team_id:
            return t.get("name") or str(team_id)
    return str(team_id) if team_id else "(no team)"


def _yn(v: Any) -> str:
    if v is None:
        return "-"
    return "yes" if v else "no"


def schedule_empty_reason(s: Dict[str, Any], now: Optional[dt.datetime] = None) -> Optional[str]:
    """Return why a schedule can't page anyone, or None if it looks populated."""
    if s.get("enabled") is False:
        return "schedule is disabled"
    rotations = s.get("rotations")
    if rotations is None:
        return None  # unknown: don't guess
    if not rotations:
        return "no rotations"
    live = []
    for r in rotations:
        end = parse_time(r.get("endDate"))
        if now is not None and end is not None and end <= now:
            continue
        live.append(r)
    if not live:
        return "all rotations have ended"
    for r in live:
        parts = [p for p in (r.get("participants") or []) if (p.get("type") or "").lower() != "none"]
        if parts:
            return None
    return "rotations have no participants"


def timeline_gaps(
    timeline: Dict[str, Any], start: dt.datetime, end: dt.datetime, min_minutes: int = 1
) -> List[Tuple[dt.datetime, dt.datetime]]:
    """Uncovered intervals in [start, end) based on the schedule's final timeline."""
    intervals: List[Tuple[dt.datetime, dt.datetime]] = []
    final = (timeline or {}).get("finalTimeline") or {}
    for rot in final.get("rotations") or []:
        for p in rot.get("periods") or []:
            rec = p.get("recipient") or {}
            if (rec.get("type") or "").lower() == "none":
                continue
            ps, pe = parse_time(p.get("startDate")), parse_time(p.get("endDate"))
            if ps is None or pe is None:
                continue
            ps, pe = max(ps, start), min(pe, end)
            if pe > ps:
                intervals.append((ps, pe))
    intervals.sort()
    gaps: List[Tuple[dt.datetime, dt.datetime]] = []
    cursor = start
    for ps, pe in intervals:
        if ps > cursor:
            gaps.append((cursor, ps))
        cursor = max(cursor, pe)
    if cursor < end:
        gaps.append((cursor, end))
    return [g for g in gaps if (g[1] - g[0]).total_seconds() >= min_minutes * 60]


def rule_priorities(criteria: Optional[Dict[str, Any]]) -> Set[str]:
    """P1/P2 values a routing rule's criteria explicitly match (best effort)."""
    found: Set[str] = set()
    for c in (criteria or {}).get("conditions") or []:
        if str(c.get("field", "")).lower() != "priority" or c.get("not"):
            continue
        val = str(c.get("expectedValue", "")).upper()
        op = str(c.get("operation", "")).lower()
        if val in ("P1", "P2") and op in ("equals", "contains", "matches", "equals-ignore-whitespace"):
            found.add(val)
        elif op == "less-than" and val in ("P2", "P3"):
            found.update({"P1", "P2"} if val == "P3" else {"P1"})
    return found


def _fmt_time(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


def _hours(delta: dt.timedelta) -> str:
    h = delta.total_seconds() / 3600.0
    return ("%.1f h" % h) if h < 48 else ("%.1f days" % (h / 24.0))


def _on_call_user_keys(snap: Dict[str, Any]) -> Set[str]:
    keys: Set[str] = set()
    refs: List[Dict[str, Any]] = []
    for s in snap.get("schedules") or []:
        for r in s.get("rotations") or []:
            refs.extend(r.get("participants") or [])
    for e in snap.get("escalations") or []:
        for r in e.get("rules") or []:
            refs.append(r.get("recipient") or {})
    for ref in refs:
        if (ref.get("type") or "").lower() == "user":
            for k in ("id", "username", "name"):
                if ref.get(k):
                    keys.add(str(ref[k]).lower())
    return keys


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #


def check_heartbeats(snap: Dict[str, Any]) -> List[Finding]:
    hbs = snap.get("heartbeats")
    if hbs is None:
        return []
    out: List[Finding] = []

    def owner(h: Dict[str, Any]) -> str:
        o = h.get("ownerTeam") or {}
        return _ref_label(o) if (o.get("id") or o.get("name")) else "(none)"

    if hbs:
        ordered = sorted(hbs, key=lambda h: (h.get("enabled") is False, str(h.get("alertPriority") or "P9"),
                                             str(h.get("name", ""))))
        out.append(Finding(
            check=1, severity="high", label="manual work",
            title="%d heartbeat(s): whatever pings them must switch to Atlassian API-token auth" % len(hbs),
            explanation=(
                "Heartbeats auto-sync to JSM Operations, but the jobs that ping them do not change by themselves. "
                "In JSM, a heartbeat ping must authenticate with an Atlassian account API token that has the "
                "read:ops-config and write:ops-config scopes. GenieKey (Opsgenie API key) authentication is not "
                "supported for JSM heartbeat pings (JSDCLOUD-18241). Find every cron job, script or monitor that "
                "pings these heartbeats, switch it to a token and the JSM ping endpoint, and confirm JSM shows a "
                "fresh ping. A missed pinger means the heartbeat expires and alerts while the job is healthy, and "
                "the real signal gets lost in the noise. Decide which Atlassian account owns the token: if that "
                "person leaves and the token is revoked, every ping stops."
            ),
            columns=["Heartbeat", "Enabled", "Interval", "Owner team", "Alert priority", "Pinger to find and switch"],
            rows=[[h.get("name", ""), _yn(h.get("enabled")),
                   "%s %s" % (h.get("interval", ""), h.get("intervalUnit", "")),
                   owner(h), h.get("alertPriority", "") or "-",
                   "job or script pinging with a GenieKey"] for h in ordered],
        ))
    no_owner = [h for h in hbs if owner(h) == "(none)" and h.get("enabled") is not False]
    if no_owner:
        out.append(Finding(
            check=1, severity="medium", label="verify in your account",
            title="%d enabled heartbeat(s) have no owner team" % len(no_owner),
            explanation=(
                "Heartbeats auto-sync to JSM Operations. This tool cannot tell how a heartbeat without an owner "
                "team appears there, or who receives its expiry alert, so verify in your account after sync. "
                "Either way, a heartbeat nobody owns can fail without anyone noticing: assign an owner team now."
            ),
            columns=["Heartbeat", "Interval", "Alert priority"],
            rows=[[h.get("name", ""), "%s %s" % (h.get("interval", ""), h.get("intervalUnit", "")),
                   h.get("alertPriority", "") or "-"] for h in no_owner],
        ))
    inactive = [h for h in hbs if h.get("enabled") is False or h.get("expired")]
    if inactive:
        out.append(Finding(
            check=1, severity="low",
            title="%d heartbeat(s) are disabled or currently expired" % len(inactive),
            explanation=(
                "Decide whether each of these should still exist. A disabled heartbeat that syncs across as-is can "
                "hide a job that stopped running long ago, and an expired one may already be ignored by everyone."
            ),
            columns=["Heartbeat", "Enabled", "Expired", "Owner team"],
            rows=[[h.get("name", ""), _yn(h.get("enabled")), _yn(h.get("expired")), owner(h)] for h in inactive],
        ))
    return out


# Integration type classification. Opsgenie type names vary ("Slack", "SlackApp", "MicrosoftTeamsV2",
# "IncomingCall", ...), so match on normalised keywords. This is a heuristic.
CHAT_KEYWORDS = ("slack", "microsoftteams", "msteams", "teams", "hangout", "googlechat", "mattermost",
                 "rocketchat", "flock", "hipchat", "stride", "zulip", "webex", "ciscospark", "chatwork",
                 "discord", "telegram", "workplace")
CALL_KEYWORDS = ("incomingcall", "callrouting", "phone")
OUTGOING_KEYWORDS = ("webhook", "jira", "servicenow", "zendesk", "freshdesk", "freshservice", "salesforce",
                     "statuspage", "zapier", "oec", "marid", "outgoing", "remedy", "cherwell", "connectwise",
                     "autotask", "topdesk")

KIND_ORDER = ("Incoming call", "Chat", "Outgoing/bidirectional", "API intake", "Email intake", "Tool integration")

KIND_PLAN = {
    "Incoming call": ("MANUAL: port the number to Twilio", "port the number to the new tool"),
    "Chat": ("MANUAL: re-authenticate or copy, then turn off the Opsgenie one", "reconnect in the new tool"),
    "Outgoing/bidirectional": ("auto-syncs; verify actions reach the other system", "rebuild in the new tool"),
    "API intake": ("keeps working (alert API stays up)", "repoint scripts and services"),
    "Email intake": ("keeps working (*.opsgenie.net email stays up)", "repoint mailbox rules and vendors"),
    "Tool integration": ("auto-syncs; send a test alert", "reconnect in the new tool"),
}


def _norm_type(i: Dict[str, Any]) -> str:
    return re.sub(r"[^a-z0-9]", "", str(i.get("type", "")).lower())


def integration_kind(i: Dict[str, Any]) -> str:
    t = _norm_type(i)
    if any(k in t for k in CALL_KEYWORDS):
        return "Incoming call"
    if any(k in t for k in CHAT_KEYWORDS):
        return "Chat"
    if "email" in t:
        return "Email intake"
    if t == "api" or t.startswith("api") or t.endswith("api"):
        return "API intake"
    if any(k in t for k in OUTGOING_KEYWORDS):
        return "Outgoing/bidirectional"
    return "Tool integration"


def _enabled_of_kind(snap: Dict[str, Any], kind: str) -> List[Dict[str, Any]]:
    return [i for i in snap.get("integrations") or []
            if i.get("enabled") is not False and integration_kind(i) == kind]


def check_chat_integrations(snap: Dict[str, Any]) -> List[Finding]:
    if snap.get("integrations") is None:
        return []
    chats = _enabled_of_kind(snap, "Chat")
    if not chats:
        return []
    return [Finding(
        check=2, severity="high", label="manual work",
        title="%d chat integration(s) (Slack, Microsoft Teams and similar) need manual migration" % len(chats),
        explanation=(
            "Chat integrations are one of the few things that do not simply carry over to JSM Operations. "
            "Re-authenticate each one in JSM, or use the copied integration. While both the Opsgenie integration "
            "and its JSM copy are active, the channel gets a duplicate notification for every alert, so turn off "
            "the Opsgenie one as soon as the JSM one is confirmed working. Re-authenticating may need a Slack or "
            "Teams workspace admin; line that person up before cutover day."
        ),
        columns=["Integration", "Type", "Team", "To do"],
        rows=[[i.get("name", ""), i.get("type", ""), _team_name(snap, i.get("teamId")),
               "re-authenticate or copy in JSM; then turn off the Opsgenie one"] for i in chats],
    )]


def check_incoming_call(snap: Dict[str, Any]) -> List[Finding]:
    if snap.get("integrations") is None:
        return []
    calls = _enabled_of_kind(snap, "Incoming call")
    if not calls:
        return []
    return [Finding(
        check=3, severity="critical", label="manual work",
        title="%d incoming call integration(s) use an Opsgenie-provided phone number: port to Twilio" % len(calls),
        explanation=(
            "Incoming call routing answers a phone number that Opsgenie provides. That number does not move to JSM "
            "Operations: port it, or replace it, using your own Twilio number and the Twilio integration. After "
            "shutdown, anyone who dials the Opsgenie-provided number (a customer, a NOC, a vendor) reaches no one. "
            "Number porting takes time, so start now, and update every runbook, status page, website and contract "
            "that lists the number."
        ),
        columns=["Integration", "Type", "Team", "To do"],
        rows=[[i.get("name", ""), i.get("type", ""), _team_name(snap, i.get("teamId")),
               "port or replace the number with Twilio; test a live call"] for i in calls],
    )]


def check_actions_and_rules(snap: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    sir_rows = []
    svc_by_id = {s.get("id"): s for s in snap.get("services") or []}
    for sid, rules in (snap.get("service_incident_rules") or {}).items():
        if rules:
            svc = svc_by_id.get(sid) or {}
            sir_rows.append([svc.get("name", sid), str(len(rules)), _team_name(snap, svc.get("teamId"))])
    if sir_rows:
        out.append(Finding(
            check=4, severity="high", label="manual work",
            title="%d service(s) with incident rules: recreate as Automation" % len(sir_rows),
            explanation=(
                "Services auto-sync to JSM Operations, but Opsgenie incident rules (the rules that turn alerts into "
                "incidents) have to be recreated as Automation rules in JSM. Until they are, matching alerts stay "
                "alerts and no incident is opened. Rebuild each rule, then send one alert that should open an "
                "incident and one that should not."
            ),
            columns=["Service", "Incident rules", "Team"],
            rows=sir_rows,
        ))
    if snap.get("integrations") is not None:
        out.append(Finding(
            check=4, severity="medium", label="verify in your account",
            title="Opsgenie actions are not visible to this tool: check for them and recreate as Automation",
            explanation=(
                "Opsgenie actions (custom alert actions and the action channels that run them) have to be recreated "
                "as Automation in JSM. The public API this tool uses does not list them, so check in the Opsgenie "
                "UI whether you use any, note what each one runs and who triggers it, and rebuild them before cutover."
            ),
        ))
        outgoing = _enabled_of_kind(snap, "Outgoing/bidirectional")
        if outgoing:
            out.append(Finding(
                check=4, severity="medium", label="verify in your account",
                title="%d outgoing or bidirectional integration(s) to verify end to end" % len(outgoing),
                explanation=(
                    "These integrations push alert activity to another system (a ticketing tool, a webhook, a script "
                    "runner) and some receive updates back. Integrations auto-sync to JSM Operations, but the other "
                    "side holds its own credentials, callback URLs and field mappings. For each one, create a test "
                    "alert in JSM, acknowledge it, add a note and close it, and confirm the other system follows. "
                    "Anything driven by custom scripts may need to be recreated as Automation. The type match is a "
                    "heuristic, so verify in your account."
                ),
                columns=["Integration", "Type", "Team"],
                rows=[[i.get("name", ""), i.get("type", ""), _team_name(snap, i.get("teamId"))] for i in outgoing],
            ))
    return out


def check_integrations(snap: Dict[str, Any]) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    ints = snap.get("integrations")
    if ints is None:
        return [], []
    teams = snap.get("teams")
    team_ids = {t.get("id") for t in teams or []}
    rr = snap.get("routing_rules") or {}
    out: List[Finding] = []

    disabled = [i for i in ints if i.get("enabled") is False]
    if disabled:
        out.append(Finding(
            check=5, severity="low",
            title="%d disabled integration(s)" % len(disabled),
            explanation=(
                "Disabled integrations sync across too, and are easy to forget. Decide for each one: retire it, or "
                "fix and enable it. Someone may still expect it to work."
            ),
            columns=["Integration", "Type", "Team"],
            rows=[[i.get("name", ""), i.get("type", ""), _team_name(snap, i.get("teamId"))] for i in disabled],
        ))

    unused_rows = []
    for i in ints:
        if i.get("enabled") is False or integration_kind(i) in ("Chat", "Outgoing/bidirectional"):
            continue
        tid = i.get("teamId")
        if not tid:
            unused_rows.append([i.get("name", ""), i.get("type", ""), "no owner team"])
        elif teams is not None and tid not in team_ids:
            unused_rows.append([i.get("name", ""), i.get("type", ""), "owner team no longer exists (%s)" % tid])
        elif tid in rr and not rr[tid]:
            unused_rows.append([i.get("name", ""), i.get("type", ""), "owner team has no routing rules"])
    if unused_rows:
        out.append(Finding(
            check=5, severity="medium", label="verify in your account",
            title="%d enabled integration(s) look unused or orphaned" % len(unused_rows),
            explanation=(
                "The API does not show when an integration last received an alert, so this is a heuristic: these "
                "integrations are enabled, but have no owner team or their team cannot route anything. They will "
                "sync across in the same state. Check each integration's alert history before you migrate or "
                "retire it."
            ),
            columns=["Integration", "Type", "Why it looks unused"],
            rows=unused_rows,
        ))

    inventory = []
    for i in ints:
        if i.get("enabled") is False:
            continue
        kind = integration_kind(i)
        on_jsm, leaving = KIND_PLAN[kind]
        inventory.append({
            "name": i.get("name", ""),
            "type": i.get("type", ""),
            "kind": kind,
            "team": _team_name(snap, i.get("teamId")),
            "team_id": i.get("teamId"),
            "on_jsm": on_jsm,
            "if_leaving_atlassian": leaving,
        })
    intake = [x for x in inventory if x["kind"] in ("API intake", "Email intake")]
    if intake:
        out.append(Finding(
            check=5, severity="medium", label="decision",
            title="%d API or email intake integration(s): keep working on JSM, repoint only if leaving Atlassian"
                  % len(intake),
            explanation=(
                "Atlassian has said the alert API endpoints at api.opsgenie.com and api.eu.opsgenie.com, and email "
                "integrations at *.opsgenie.net addresses, keep working indefinitely. If you are moving to JSM "
                "Operations, the scripts, CI jobs, vendors and mailbox rules that feed these integrations can stay "
                "as they are; send one test alert through each after sync. If you are leaving Atlassian, every one "
                "of these senders must be found and repointed, and they are the ones teams miss most often."
            ),
            columns=["Integration", "Kind", "Team", "Sender(s) behind it"],
            rows=[[x["name"], x["kind"], x["team"],
                   "mailbox rules or vendors emailing this address" if x["kind"] == "Email intake"
                   else "scripts, jobs or services calling the alert API with this key"] for x in intake],
        ))
    return out, inventory


def check_team_routing(snap: Dict[str, Any], now: Optional[dt.datetime] = None) -> List[Finding]:
    teams = snap.get("teams")
    if teams is None:
        return []
    rr = snap.get("routing_rules") or {}
    esc_idx = _index(snap.get("escalations"), "id", "name")
    sch_idx = _index(snap.get("schedules"), "id", "name")
    esc_known = snap.get("escalations") is not None
    sch_known = snap.get("schedules") is not None
    out: List[Finding] = []

    no_rules = [t for t in teams if t.get("id") in rr and not rr[t.get("id")]]
    if no_rules:
        out.append(Finding(
            check=6, severity="high",
            title="%d team(s) have no routing rules" % len(no_rules),
            explanation=(
                "Alerts assigned to these teams have nowhere to go. Opsgenie normally gives every team a default "
                "rule, so an empty list usually means someone removed it. Routing rules auto-sync to JSM "
                "Operations as they are, so fix this in Opsgenie before the sync."
            ),
            columns=["Team"],
            rows=[[t.get("name", t.get("id", ""))] for t in no_rules],
        ))

    broken_rows, none_rows = [], []
    for t in teams:
        for r in rr.get(t.get("id")) or []:
            notify = r.get("notify") or {}
            ntype = (notify.get("type") or "").lower()
            rname = r.get("name") or ("Default rule" if r.get("isDefault") else "(unnamed rule)")
            tname = t.get("name", "")
            if ntype in ("", "none"):
                none_rows.append([tname, rname, "notifies no one"])
            elif ntype == "escalation" and esc_known:
                e = _lookup(esc_idx, notify, "id", "name")
                if e is None:
                    broken_rows.append([tname, rname, "escalation '%s'" % _ref_label(notify), "does not exist"])
                elif not e.get("rules"):
                    broken_rows.append([tname, rname, "escalation '%s'" % _ref_label(notify), "has no rules"])
            elif ntype == "schedule" and sch_known:
                s = _lookup(sch_idx, notify, "id", "name")
                if s is None:
                    broken_rows.append([tname, rname, "schedule '%s'" % _ref_label(notify), "does not exist"])
                else:
                    why = schedule_empty_reason(s, now)
                    if why:
                        broken_rows.append([tname, rname, "schedule '%s'" % _ref_label(notify), why])
    if broken_rows:
        out.append(Finding(
            check=6, severity="critical",
            title="%d routing rule(s) point to a missing or empty escalation or schedule" % len(broken_rows),
            explanation=(
                "Alerts matching these rules go to a target that cannot page anyone. This is broken today, not only "
                "at cutover. Routing rules auto-sync to JSM Operations as they are, so these routes arrive still "
                "broken unless you fix them first."
            ),
            columns=["Team", "Routing rule", "Target", "Problem"],
            rows=broken_rows,
        ))
    if none_rows:
        out.append(Finding(
            check=6, severity="medium",
            title="%d routing rule(s) notify no one" % len(none_rows),
            explanation=(
                "A rule set to notify 'none' drops matching alerts on purpose. Confirm each one is intentional, and "
                "check after sync that JSM still drops these alerts the way you expect."
            ),
            columns=["Team", "Routing rule", "Behaviour"],
            rows=none_rows,
        ))
    return out


def check_escalations(snap: Dict[str, Any], now: Optional[dt.datetime] = None) -> List[Finding]:
    escs = snap.get("escalations")
    if escs is None:
        return []
    users_known = snap.get("users") is not None
    teams_known = snap.get("teams") is not None
    sch_known = snap.get("schedules") is not None
    user_idx = _index(snap.get("users"), "id", "username")
    team_idx = _index(snap.get("teams"), "id", "name")
    sch_idx = _index(snap.get("schedules"), "id", "name")
    out: List[Finding] = []
    all_broken_rows, some_broken_rows, empty = [], [], []
    for e in escs:
        rules = e.get("rules") or []
        if not rules:
            empty.append([e.get("name", ""), _ref_label(e.get("ownerTeam")) if e.get("ownerTeam") else "(none)"])
            continue
        problems = []
        for n, r in enumerate(rules, 1):
            rec = r.get("recipient") or {}
            rtype = (rec.get("type") or "").lower()
            problem = None
            if rtype == "user" and users_known and _lookup(user_idx, rec, "id", "username") is None:
                problem = "user not found (deleted?)"
            elif rtype == "team" and teams_known and _lookup(team_idx, rec, "id", "name") is None:
                problem = "team not found (deleted?)"
            elif rtype == "schedule" and sch_known:
                s = _lookup(sch_idx, rec, "id", "name")
                if s is None:
                    problem = "schedule not found (deleted?)"
                else:
                    why = schedule_empty_reason(s, now)
                    if why:
                        problem = "schedule is empty: " + why
            if problem:
                delay = r.get("delay") or {}
                problems.append([e.get("name", ""), str(n), "%s '%s'" % (rtype or "?", _ref_label(rec)),
                                 "%s %s" % (delay.get("timeAmount", 0), delay.get("timeUnit", "minutes")), problem])
        if problems and len(problems) == len(rules):
            all_broken_rows.extend(problems)
        else:
            some_broken_rows.extend(problems)
    if all_broken_rows:
        names = sorted({r[0] for r in all_broken_rows})
        out.append(Finding(
            check=7, severity="critical",
            title="%d escalation(s) where every step is broken" % len(names),
            explanation=(
                "Every rule in these escalations points to an empty schedule or a deleted user or team. An alert "
                "that reaches them pages no one."
            ),
            columns=["Escalation", "Step", "Recipient", "Delay", "Problem"],
            rows=all_broken_rows,
        ))
    if some_broken_rows:
        out.append(Finding(
            check=7, severity="high",
            title="%d escalation step(s) reference empty schedules or deleted users/teams" % len(some_broken_rows),
            explanation=(
                "These steps silently do nothing, so the escalation is weaker than it looks on paper. Escalations "
                "auto-sync to JSM Operations as they are, so clean these up before the sync."
            ),
            columns=["Escalation", "Step", "Recipient", "Delay", "Problem"],
            rows=some_broken_rows,
        ))
    if empty:
        out.append(Finding(
            check=7, severity="medium",
            title="%d escalation(s) have no rules" % len(empty),
            explanation="An escalation with no rules notifies no one. Retire it or fill it before migrating.",
            columns=["Escalation", "Owner team"],
            rows=empty,
        ))
    return out


def check_schedules(snap: Dict[str, Any], now: dt.datetime, days: int = 14) -> List[Finding]:
    scheds = snap.get("schedules")
    if scheds is None:
        return []
    out: List[Finding] = []
    empty_rows = []
    for s in scheds:
        why = schedule_empty_reason(s, now)
        if why:
            empty_rows.append([s.get("name", ""),
                               _ref_label(s.get("ownerTeam")) if s.get("ownerTeam") else "(none)", why])
    if empty_rows:
        out.append(Finding(
            check=8, severity="high",
            title="%d schedule(s) have no rotations or no participants" % len(empty_rows),
            explanation=(
                "These schedules cannot put anyone on call, so anything routed to them is effectively unrouted. "
                "Schedules auto-sync to JSM Operations as they are, so fill or retire them first."
            ),
            columns=["Schedule", "Owner team", "Problem"],
            rows=empty_rows,
        ))
    end = now + dt.timedelta(days=days)
    gap_rows = []
    timelines = snap.get("timelines") or {}
    for s in scheds:
        tl = timelines.get(s.get("id"))
        if tl is None:
            continue
        gaps = timeline_gaps(tl, now, end)
        if not gaps:
            continue
        total = sum((g[1] - g[0] for g in gaps), dt.timedelta())
        first = gaps[0]
        gap_rows.append([s.get("name", ""), str(len(gaps)), _hours(total),
                         "%s to %s" % (_fmt_time(first[0]), _fmt_time(first[1]))])
    if gap_rows:
        out.append(Finding(
            check=8, severity="high",
            title="%d schedule(s) have on-call gaps in the next %d days" % (len(gap_rows), days),
            explanation=(
                "Computed from each schedule's final timeline (rotations, restrictions and overrides). During a gap "
                "nobody is on call for that schedule. Some gaps are deliberate, such as business-hours schedules, but "
                "each one should be a decision. Compare the same window in JSM after sync."
            ),
            columns=["Schedule", "Gaps", "Total uncovered", "First gap"],
            rows=gap_rows,
        ))
    return out


def check_users(snap: Dict[str, Any]) -> List[Finding]:
    users = snap.get("users")
    if users is None:
        return []
    rules_by_user = snap.get("notification_rules") or {}
    contacts_by_user = snap.get("contacts") or {}
    on_call = _on_call_user_keys(snap)
    out: List[Finding] = []
    no_rules_oncall, no_rules_other, no_new_alert, email_only = [], [], [], []
    for u in users:
        if u.get("blocked"):
            continue
        uid = u.get("id")
        if uid not in rules_by_user:
            continue  # not read
        name = u.get("username") or u.get("fullName") or uid
        is_on_call = any(str(u.get(k)).lower() in on_call for k in ("id", "username") if u.get(k))
        role = "on call" if is_on_call else "not on any schedule/escalation"
        rules = rules_by_user[uid] or []
        if not rules:
            (no_rules_oncall if is_on_call else no_rules_other).append([name, role])
            continue
        create = [r for r in rules if r.get("actionType") == "create-alert" and r.get("enabled", True)]
        if not create:
            no_new_alert.append([name, role, "no enabled rule for new alerts"])
            continue
        methods: Set[str] = set()
        steps_known = False
        for r in create:
            if "steps" in r:
                steps_known = True
                for st in r.get("steps") or []:
                    if st.get("enabled", True):
                        m = ((st.get("contact") or {}).get("method") or "").lower()
                        if m:
                            methods.add(m)
        source = "notification rule steps"
        if not steps_known:
            if uid not in contacts_by_user:
                continue
            source = "contact methods"
            for c in contacts_by_user.get(uid) or []:
                if (c.get("status") or {}).get("enabled", True):
                    m = (c.get("method") or "").lower()
                    if m:
                        methods.add(m)
        if methods and methods <= {"email"}:
            email_only.append([name, role, source])
    if no_rules_oncall:
        out.append(Finding(
            check=9, severity="high",
            title="%d on-call user(s) have no notification rules" % len(no_rules_oncall),
            explanation=(
                "These people are on a schedule or escalation, but Opsgenie has no rule telling it how to reach them. "
                "When they are paged they may never hear about it. Notification rules auto-sync to JSM Operations, "
                "so an empty set stays empty: fix it in Opsgenie now."
            ),
            columns=["User", "Role"], rows=no_rules_oncall,
        ))
    if no_new_alert:
        out.append(Finding(
            check=9, severity="high" if any(r[1] == "on call" for r in no_new_alert) else "low",
            title="%d user(s) have no enabled rule for new alerts" % len(no_new_alert),
            explanation="These users have notification rules, but none of them is enabled for new alerts.",
            columns=["User", "Role", "Problem"], rows=no_new_alert,
        ))
    if email_only:
        out.append(Finding(
            check=9, severity="high" if any(r[1] == "on call" for r in email_only) else "medium",
            title="%d user(s) are reached only by email for new alerts" % len(email_only),
            explanation=(
                "Email is not a paging channel: nobody wakes up for it, and one mail filter can hide it. Add a push, "
                "SMS or voice step for critical alerts now, and the Jira Cloud mobile app in JSM. Mobile app push may "
                "not appear as a contact method in the API, so verify in your account."
            ),
            columns=["User", "Role", "Based on"], rows=email_only,
        ))
    if no_rules_other:
        out.append(Finding(
            check=9, severity="low",
            title="%d other user(s) have no notification rules" % len(no_rules_other),
            explanation="Not on call at the moment, but they cannot be paged if someone adds them to a rotation.",
            columns=["User", "Role"], rows=no_rules_other,
        ))
    return out


def _new_alert_methods(snap: Dict[str, Any], uid: Any) -> Optional[Set[str]]:
    """Contact methods used for new alerts: rule steps first, falling back to contact methods. None if unknown."""
    rules = (snap.get("notification_rules") or {}).get(uid)
    methods: Set[str] = set()
    steps_known = False
    for r in rules or []:
        if r.get("actionType") == "create-alert" and r.get("enabled", True) and "steps" in r:
            steps_known = True
            for st in r.get("steps") or []:
                if st.get("enabled", True):
                    m = ((st.get("contact") or {}).get("method") or "").lower()
                    if m:
                        methods.add(m)
    if steps_known:
        return methods
    contacts = (snap.get("contacts") or {}).get(uid)
    if contacts is None:
        return None
    for c in contacts:
        if (c.get("status") or {}).get("enabled", True):
            m = (c.get("method") or "").lower()
            if m:
                methods.add(m)
    return methods


def check_contact_updates(snap: Dict[str, Any]) -> List[Finding]:
    users = snap.get("users")
    if users is None:
        return []
    on_call = _on_call_user_keys(snap)
    out: List[Finding] = []
    rows = []
    for u in users:
        if u.get("blocked"):
            continue
        methods = _new_alert_methods(snap, u.get("id"))
        if methods is None:
            continue
        name = u.get("username") or u.get("fullName") or u.get("id")
        is_on_call = any(str(u.get(k)).lower() in on_call for k in ("id", "username") if u.get(k))
        app = "mobile" in methods
        sms_voice = sorted(methods & {"sms", "voice"})
        if not app and not sms_voice:
            continue
        push = "Opsgenie app only" if app else "none"
        rows.append([name, "on call" if is_on_call else "not on call", push,
                     (", ".join(sms_voice) + ": save the new sender vCard") if sms_voice else "-"])
    if rows:
        rows.sort(key=lambda r: (r[1] != "on call", r[2] != "Opsgenie app only", r[0]))
        out.append(Finding(
            check=9, severity="info", label="manual work",
            title="%d user(s) should add the Jira Cloud mobile app and save the new SMS/voice sender" % len(rows),
            explanation=(
                "The Jira Cloud mobile app is the push channel in JSM Operations, and it has to be added as a contact "
                "method for each person by hand. Anyone whose push today is only the Opsgenie app (method 'mobile') "
                "loses push at shutdown unless it is added. SMS and voice notifications will come from new "
                "sender IDs after shutdown, so everyone who gets texts or calls should save the new sender vCard to their phone's "
                "contacts, or the 3 a.m. call may be screened as spam or blocked by Do Not Disturb. The API shows "
                "only Opsgenie contact methods, so verify the Jira Cloud app setup in your account."
            ),
            columns=["User", "Role", "Push today", "SMS/voice"],
            rows=rows,
        ))
    out.append(Finding(
        check=9, severity="info", label="verify in your account",
        title="Single sign-on: recreate it with Atlassian Guard",
        explanation=(
            "If people sign in to Opsgenie through SSO (SAML), that does not carry over: set up SSO for the Atlassian "
            "organisation with Atlassian Guard before cutover, and have every on-call person sign in to JSM and the "
            "Jira Cloud mobile app once, well before cutover. The API cannot see SSO settings."
        ),
    ))
    return out


CONFIG_API_GREP = [
    ["opsgenie.com/v2/users", "Users", "includes contacts and per-user calls"],
    ["opsgenie.com/v2/teams", "Teams", "includes team members and routing rules"],
    ["opsgenie.com/v2/schedules", "Schedules", "includes rotations, overrides, on-calls and timelines"],
    ["/notification-rules", "Notifications", "per-user notification rules and steps"],
    ["GenieKey", "any", "the Opsgenie auth header; every hit is worth a look"],
    ["opsgenie_user, opsgenie_team, opsgenie_schedule, opsgenie_notification_rule", "Users, Teams, "
     "Schedules, Notifications", "Terraform resources from the Opsgenie provider"],
    ["opsgenie-sdk, opsgenie-go-sdk, opsgenie-sdk-python, opsgenie-java-sdk", "any", "Opsgenie SDKs in "
     "dependency files"],
]


def check_config_api(snap: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    cfg = [i for i in snap.get("integrations") or []
           if i.get("enabled") is not False and integration_kind(i) == "API intake"
           and i.get("allowConfigurationAccess")]
    if cfg:
        out.append(Finding(
            check=10, severity="medium", label="verify in your account",
            title="%d API integration(s) allow configuration access: their callers may use the config APIs" % len(cfg),
            explanation=(
                "These API integration keys can call the configuration APIs, not just the alert API. Whatever holds "
                "the key may be managing users, teams or schedules, and that part stops working when the config "
                "APIs retire. Find the caller and check what it does. If it only sends alerts, turn configuration "
                "access off."
            ),
            columns=["Integration", "Team", "Key holder to find"],
            rows=[[i.get("name", ""), _team_name(snap, i.get("teamId")), "script, job or service using this key"]
                  for i in cfg],
        ))
    out.append(Finding(
        check=10, severity="info", label="checklist",
        title="Config API consumers: move them to the JSM Ops REST API before April 2027",
        explanation=(
            "In April 2027 the Opsgenie configuration API endpoints (Users, Teams, Schedules, Notifications) retire. "
            "Anything that calls them has to move to the JSM Operations REST API, which uses Atlassian "
            "authentication instead of a GenieKey. The alert API is not affected. This tool cannot see who calls "
            "your account, so work through this list:\n\n"
            "- [ ] Search every repo, CI pipeline and config store for the patterns in the table below.\n"
            "- [ ] Check Terraform or other infrastructure-as-code that manages Opsgenie users, teams or schedules.\n"
            "- [ ] Check HR or identity sync jobs that add and remove Opsgenie users or team members.\n"
            "- [ ] Check bots, dashboards and status pages that read who is on call.\n"
            "- [ ] Check reporting scripts and spreadsheets that pull schedules or notification rules.\n"
            "- [ ] List the Opsgenie API keys in Settings, and find what uses each key that has configuration access.\n"
            "- [ ] For each caller: name an owner, pick the JSM Ops REST API replacement, and set a date before "
            "April 2027."
        ),
        columns=["Grep for", "API", "Notes"],
        rows=CONFIG_API_GREP,
    ))
    return out


def _filter_is_conditional(flt: Optional[Dict[str, Any]]) -> bool:
    if not flt:
        return False
    mt = str(flt.get("conditionMatchType") or flt.get("type") or "").lower()
    return bool(flt.get("conditions")) or bool(mt and mt != "match-all")


AUTO_SYNC_NOTE = ("Atlassian says this configuration auto-syncs to JSM Operations. Spot-check a few after sync; "
                  "rebuild by hand only if you are leaving Atlassian.")


def check_auto_synced(snap: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    label = "auto-syncs to JSM"
    ap = snap.get("alert_policies")
    if ap:
        out.append(Finding(
            check=11, severity="low", label=label,
            title="%d alert policy(ies)" % len(ap),
            explanation=(
                "Alert policies modify, deduplicate, suppress or auto-close alerts as they arrive. " + AUTO_SYNC_NOTE +
                " If you do leave, a missing suppression policy shows up as noise on day one, and a missing modify "
                "policy can change routing without anyone noticing."
            ),
            columns=["Policy", "Type", "Scope", "Enabled"],
            rows=[[p.get("name", ""), p.get("type", "alert"), p.get("_scope", "global"), _yn(p.get("enabled"))]
                  for p in ap],
        ))
    npol = snap.get("notification_policies")
    if npol:
        out.append(Finding(
            check=11, severity="low", label=label,
            title="%d notification policy(ies)" % len(npol),
            explanation=(
                "Notification policies delay, suppress, auto-restart or auto-close notifications for a team, so they "
                "decide when people get woken up. " + AUTO_SYNC_NOTE
            ),
            columns=["Policy", "Team", "Enabled"],
            rows=[[p.get("name", ""), p.get("_scope", ""), _yn(p.get("enabled"))] for p in npol],
        ))
    filt_rows = []
    names = {i.get("id"): i.get("name", i.get("id")) for i in snap.get("integrations") or []}
    for iid, acts in (snap.get("integration_actions") or {}).items():
        if not isinstance(acts, dict):
            continue
        for group, items in acts.items():
            if not isinstance(items, list):
                continue
            for a in items:
                flt = a.get("filter") if isinstance(a, dict) else None
                if str(group).lower() == "ignore" or _filter_is_conditional(flt):
                    n = len((flt or {}).get("conditions") or [])
                    filt_rows.append([names.get(iid, iid), str(group), a.get("name", ""), "%d condition(s)" % n])
    if filt_rows:
        out.append(Finding(
            check=11, severity="low", label=label,
            title="%d integration action(s) with alert filters" % len(filt_rows),
            explanation=(
                "Integration filters decide which incoming events become alerts, and ignore actions drop events "
                "entirely. They live inside each integration, which auto-syncs. After sync, send one test event that "
                "should be filtered and one that should not. If you leave Atlassian, each one must be rebuilt."
            ),
            columns=["Integration", "Action group", "Action", "Filter"],
            rows=filt_rows,
        ))
    tr_rows = []
    for t in snap.get("teams") or []:
        for r in (snap.get("routing_rules") or {}).get(t.get("id")) or []:
            if r.get("timeRestriction"):
                tr_rows.append([t.get("name", ""), r.get("name") or "Default rule",
                                str((r.get("timeRestriction") or {}).get("type", "time restricted"))])
    if tr_rows:
        out.append(Finding(
            check=11, severity="low", label="verify in your account",
            title="%d time-restricted routing rule(s)" % len(tr_rows),
            explanation=(
                "Routing rules auto-sync, but time-of-day logic is easy to get subtly wrong across time zones. After "
                "sync, test an alert inside and outside each window."
            ),
            columns=["Team", "Routing rule", "Restriction"], rows=tr_rows,
        ))
    mw = snap.get("maintenance")
    if mw:
        out.append(Finding(
            check=11, severity="low", label="verify in your account",
            title="%d active or upcoming maintenance window(s)" % len(mw),
            explanation=(
                "Maintenance windows suppress alerts, and they are not on Atlassian's list of configuration that "
                "auto-syncs. Check that any window planned after your cutover date exists in JSM, or those alerts "
                "will page people."
            ),
            columns=["Description", "Status", "Start", "End"],
            rows=[[m.get("description", ""), m.get("status", ""),
                   (m.get("time") or {}).get("startDate", "-"), (m.get("time") or {}).get("endDate", "-")]
                  for m in mw],
        ))
    svcs = snap.get("services")
    if svcs:
        out.append(Finding(
            check=11, severity="info", label=label,
            title="%d service(s) in the Opsgenie service catalog" % len(svcs),
            explanation=("Services auto-sync to JSM Operations. Their incident rules do not (see check 4). If you "
                         "leave Atlassian, map each service to its equivalent, owned by the same team."),
            columns=["Service", "Team"],
            rows=[[s.get("name", ""), _team_name(snap, s.get("teamId"))] for s in svcs],
        ))
    return out


# --------------------------------------------------------------------------- #
# Critical paths
# --------------------------------------------------------------------------- #


def critical_paths(snap: Dict[str, Any], now: Optional[dt.datetime] = None, limit: int = 10) -> List[Dict[str, Any]]:
    """Pick the paths most worth proving end to end.

    Heuristic: P1/P2 routing first, then default routes of the teams with the most
    alert sources, plus incoming call numbers and P1/P2 heartbeats. Each path carries
    its status today.
    """
    teams = snap.get("teams") or []
    rr = snap.get("routing_rules") or {}
    ints = [i for i in snap.get("integrations") or [] if i.get("enabled") is not False
            and integration_kind(i) not in ("Chat", "Outgoing/bidirectional")]
    by_team: Dict[Any, List[Dict[str, Any]]] = {}
    for i in ints:
        by_team.setdefault(i.get("teamId"), []).append(i)
    esc_idx = _index(snap.get("escalations"), "id", "name")
    sch_idx = _index(snap.get("schedules"), "id", "name")
    user_idx = _index(snap.get("users"), "id", "username")
    team_idx = _index(snap.get("teams"), "id", "name")

    def step_works(rec: Dict[str, Any]) -> bool:
        rtype = (rec.get("type") or "").lower()
        if rtype == "schedule":
            s = _lookup(sch_idx, rec, "id", "name")
            return s is not None and not schedule_empty_reason(s, now)
        if rtype == "user" and snap.get("users") is not None:
            return _lookup(user_idx, rec, "id", "username") is not None
        if rtype == "team" and snap.get("teams") is not None:
            return _lookup(team_idx, rec, "id", "name") is not None
        return True

    def target_status(notify: Dict[str, Any]) -> str:
        ntype = (notify.get("type") or "").lower()
        if ntype in ("", "none"):
            return "BROKEN: notifies no one"
        if ntype == "escalation" and snap.get("escalations") is not None:
            e = _lookup(esc_idx, notify, "id", "name")
            if e is None:
                return "BROKEN: escalation missing"
            rules = e.get("rules") or []
            if not rules:
                return "BROKEN: escalation has no rules"
            working = [step_works(r.get("recipient") or {}) for r in rules]
            if not any(working):
                return "BROKEN: escalation pages no one"
            if not all(working):
                return "AT RISK: some escalation steps broken"
        if ntype == "schedule" and snap.get("schedules") is not None:
            s = _lookup(sch_idx, notify, "id", "name")
            if s is None:
                return "BROKEN: schedule missing"
            if schedule_empty_reason(s, now):
                return "BROKEN: schedule empty"
        return "ok"

    def sources_text(team_ints: List[Dict[str, Any]]) -> str:
        if not team_ints:
            return "Any source"
        names = sorted(i.get("name", "?") for i in team_ints)
        txt = ", ".join(names[:3])
        if len(names) > 3:
            txt += " +%d more" % (len(names) - 3)
        return txt

    paths: List[Dict[str, Any]] = []
    for t in teams:
        tid = t.get("id")
        tints = by_team.get(tid, [])
        rules = rr.get(tid)
        if rules is None:
            continue
        if not rules:
            paths.append({
                "score": 40 + 4 * min(len(tints), 10),
                "path": "%s -> Team %s -> (no routing rules)" % (sources_text(tints), t.get("name", tid)),
                "why": "Team has %d alert source(s) but no routing" % len(tints),
                "status": "BROKEN: no routing rules",
                "test": "Fix routing, then send a synthetic alert from each source",
            })
            continue
        for r in rules:
            pr = rule_priorities(r.get("criteria"))
            notify = r.get("notify") or {}
            if "P1" in pr:
                base, why = 100, "P1 routing"
            elif "P2" in pr:
                base, why = 85, "P2 routing"
            elif r.get("isDefault"):
                base, why = 50, "Default route"
            else:
                base, why = 30, "Conditional route"
            score = base + 4 * min(len(tints), 10)
            rname = r.get("name") or ("Default rule" if r.get("isDefault") else "rule")
            prio = "/".join(sorted(pr)) if pr else "matching"
            ntype = (notify.get("type") or "none").lower()
            target = "notifies no one" if ntype == "none" else "%s '%s'" % (ntype, _ref_label(notify))
            paths.append({
                "score": score,
                "path": "%s -> Team %s -> rule '%s' -> %s" % (sources_text(tints), t.get("name", tid), rname, target),
                "why": "%s; team has %d alert source(s)" % (why, len(tints)),
                "status": target_status(notify),
                "test": "Send a synthetic %s alert; confirm the on-call person is paged and can acknowledge" % prio,
            })
    for h in snap.get("heartbeats") or []:
        prio = str(h.get("alertPriority", "")).upper()
        if prio not in ("P1", "P2") or h.get("enabled") is False:
            continue
        owner = h.get("ownerTeam") or {}
        has_owner = bool(owner.get("id") or owner.get("name"))
        paths.append({
            "score": 90 if prio == "P1" else 75,
            "path": "Heartbeat %s (%s) -> %s" % (
                h.get("name", ""), prio, ("Team " + _ref_label(owner)) if has_owner else "(no owner team)"
            ),
            "why": "%s heartbeat: a missed ping is the only signal" % prio,
            "status": ("AT RISK: pinger must switch to API-token auth" if has_owner
                       else "AT RISK: no owner team; pinger must switch to API-token auth"),
            "test": "After sync, switch the pinger to an Atlassian API token, confirm JSM sees the ping, then pause "
                    "the job once and confirm the expiry alert pages someone",
        })
    for i in ints:
        if integration_kind(i) != "Incoming call":
            continue
        paths.append({
            "score": 95,
            "path": "Phone call to %s -> Team %s" % (i.get("name", ""), _team_name(snap, i.get("teamId"))),
            "why": "Callers dial an Opsgenie-provided number; it stops at shutdown",
            "status": "AT RISK: number must be ported to Twilio",
            "test": "Port or replace the number with Twilio, place a real call, confirm the on-call person is paged",
        })
    paths.sort(key=lambda p: (-p["score"], p["path"]))
    return paths[:limit]


# --------------------------------------------------------------------------- #
# Audit orchestration
# --------------------------------------------------------------------------- #


def _totals(snap: Dict[str, Any]) -> Dict[str, Any]:
    def n(key: str) -> Any:
        v = snap.get(key)
        return "not checked" if v is None else len(v)

    return {
        "Teams": n("teams"),
        "Users": n("users"),
        "Integrations": n("integrations"),
        "Heartbeats": n("heartbeats"),
        "Escalations": n("escalations"),
        "Schedules": n("schedules"),
        "Services": n("services"),
        "Alert policies": n("alert_policies"),
        "Notification policies": n("notification_policies"),
        "Maintenance windows (active/upcoming)": n("maintenance"),
    }


def run_checks(snap: Dict[str, Any], now: dt.datetime, days: int = 14) -> Dict[str, Any]:
    findings: List[Finding] = []
    findings += check_heartbeats(snap)
    findings += check_chat_integrations(snap)
    findings += check_incoming_call(snap)
    findings += check_actions_and_rules(snap)
    f5, inventory = check_integrations(snap)
    findings += f5
    findings += check_team_routing(snap, now)
    findings += check_escalations(snap, now)
    findings += check_schedules(snap, now, days)
    findings += check_users(snap)
    findings += check_contact_updates(snap)
    findings += check_config_api(snap)
    findings += check_auto_synced(snap)
    findings.sort(key=lambda f: (f.check, SEVERITIES.index(f.severity)))
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return {
        "findings": findings,
        "inventory": inventory,
        "critical_paths": critical_paths(snap, now),
        "counts": counts,
        "totals": _totals(snap),
        "not_checked": snap.get("not_checked") or [],
    }


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #


def _cell(v: Any) -> str:
    s = str(v if v is not None else "")
    return s.replace("|", "\\|").replace("\n", " ").strip() or "-"


def _table(columns: List[str], rows: List[List[Any]], max_rows: int = MAX_ROWS) -> List[str]:
    lines = ["| " + " | ".join(_cell(c) for c in columns) + " |",
             "|" + "|".join("---" for _ in columns) + "|"]
    for r in rows[:max_rows]:
        lines.append("| " + " | ".join(_cell(c) for c in r) + " |")
    if len(rows) > max_rows:
        lines.append("")
        lines.append("_...and %d more. Use --json for the full list._" % (len(rows) - max_rows))
    return lines


def render_markdown(result: Dict[str, Any], meta: Dict[str, Any]) -> str:
    now: dt.datetime = meta["now"]
    days_left = (EOS_DATE - now.date()).days
    L: List[str] = []
    L.append("# Opsgenie Cutover Audit")
    L.append("")
    L.append("- **Generated:** %s" % _fmt_time(now))
    L.append("- **Account region:** %s" % meta.get("region", "US"))
    L.append("- **Mode:** %s" % ("demo (built-in fake data, no API key used)" if meta.get("demo") else "live, read-only"))
    if days_left >= 0:
        L.append("- **Opsgenie end of support:** April 5, 2027 (%d days from this report)" % days_left)
    else:
        L.append("- **Opsgenie end of support:** April 5, 2027 (passed %d days ago)" % -days_left)
    L.append("- **Tool:** opsgenie-cutover-audit %s" % __version__)
    L.append("")
    L.append("> This audit is read-only. The tool made only GET requests to the Opsgenie API; nothing in the account "
             "was created, changed or deleted. Treat findings as starting points and verify each one in your account.")
    L.append("")
    L.append("## What moves by itself, and what does not")
    L.append("")
    L.append("Based on Atlassian's own posts (see [Sources](#sources)):")
    L.append("")
    L.append("- **Auto-syncs to JSM Operations:** users, teams, schedules, escalations, routing rules, notification "
             "rules, integrations, policies, heartbeats and services. Anything broken in Opsgenie arrives broken.")
    L.append("- **Keeps working indefinitely:** the alert API at api.opsgenie.com and api.eu.opsgenie.com, and "
             "email integrations at *.opsgenie.net addresses.")
    L.append("- **Retires in %s:** the configuration APIs (Users, Teams, Schedules, Notifications). Callers must "
             "move to the JSM Ops REST API with new authentication." % CONFIG_API_RETIREMENT)
    L.append("- **Manual work:** heartbeat pingers (Atlassian API token, not GenieKey), Slack and Microsoft Teams "
             "chat integrations, Opsgenie actions and incident rules (recreate as Automation), Opsgenie-provided "
             "phone numbers (port to Twilio), SSO (Atlassian Guard), the Jira Cloud mobile app as a contact method, "
             "and the new SMS/voice sender IDs.")
    L.append("")

    counts = result["counts"]
    L.append("## Summary")
    L.append("")
    L += _table(["Severity", "Findings", "Meaning"], [
        ["Critical", counts["critical"], "Alerts can reach no one today, or will at cutover"],
        ["High", counts["high"], "Manual work required, or breaks at cutover if missed"],
        ["Medium", counts["medium"], "Needs a decision or a check in your account"],
        ["Low", counts["low"], "Clean-up, or auto-synced config to spot-check"],
        ["Info", counts["info"], "Checklists and inventory for planning"],
    ])
    L.append("")
    L.append("**What was read**")
    L.append("")
    L += _table(["Object", "Count"], [[k, v] for k, v in result["totals"].items()])
    L.append("")
    if result["not_checked"]:
        L.append("Some areas could not be read with this key. See [Not checked](#not-checked).")
        L.append("")

    paths = result["critical_paths"]
    L.append("## Top %d critical paths to test end to end" % (len(paths) or 10))
    L.append("")
    L.append("Chosen heuristically: P1/P2 routing first, then the default routes of teams with the most "
             "alert sources, plus incoming call numbers and P1/P2 heartbeats. Fix anything marked BROKEN or "
             "AT RISK first.")
    L.append("")
    if paths:
        L += _table(["#", "Path", "Why", "Status today", "How to prove it"],
                    [[str(n), p["path"], p["why"], p["status"], p["test"]] for n, p in enumerate(paths, 1)])
    else:
        L.append("_No routing data was available to build paths._")
    L.append("")

    L.append("## Findings")
    L.append("")
    by_check: Dict[int, List[Finding]] = {}
    for f in result["findings"]:
        by_check.setdefault(f.check, []).append(f)
    for check in sorted(CHECK_NAMES):
        L.append("### %d. %s" % (check, CHECK_NAMES[check]))
        L.append("")
        fs = by_check.get(check, [])
        if not fs:
            L.append("_No issues found%s._" % (" in the parts that could be read" if result["not_checked"] else ""))
            L.append("")
            continue
        for f in fs:
            tag = " _(%s)_" % f.label if f.label else ""
            L.append("#### [%s] %s%s" % (f.severity.upper(), f.title, tag))
            L.append("")
            L.append(f.explanation)
            L.append("")
            if f.rows:
                L += _table(f.columns, f.rows)
                L.append("")

    if result["inventory"]:
        L.append("## Integration inventory")
        L.append("")
        L.append("Every enabled integration, with what it needs if you move to JSM Operations and if you leave "
                 "Atlassian instead. Tick each one off once a test alert (or call) has gone through it after cutover.")
        L.append("")
        inv = sorted(result["inventory"], key=lambda x: (KIND_ORDER.index(x["kind"]), x["team"], x["name"]))
        L += _table(["Done", "Integration", "Type", "Kind", "Team", "Moving to JSM Operations",
                     "Leaving Atlassian"],
                    [["[ ]", x["name"], x["type"], x["kind"], x["team"], x["on_jsm"], x["if_leaving_atlassian"]]
                     for x in inv], max_rows=500)
        L.append("")

    L.append("## Not checked")
    L.append("")
    if result["not_checked"]:
        L.append("These areas could not be read with this API key, so the related checks are incomplete. "
                 "Not checked does not mean fine.")
        L.append("")
        L += _table(["Area", "Reason", "Failed calls"],
                    [[e["area"], e["reason"], str(e["count"])] for e in result["not_checked"]])
    else:
        L.append("Everything the tool looks at was readable with this key.")
    L.append("")
    L.append("## Limitations")
    L.append("")
    L.append("- Uses only the documented Opsgenie REST API. It cannot see integration alert history, so "
             "\"unused\" is a heuristic.")
    L.append("- Statements about what auto-syncs or needs manual work come from Atlassian's posts listed under "
             "Sources. Atlassian may change the migration; verify against its current documentation.")
    L.append("- Chat, incoming call and outgoing integrations are recognised by type name, which is a heuristic.")
    L.append("- It cannot see Opsgenie actions, SSO settings, Jira Cloud mobile app setup, or who calls your "
             "configuration APIs. Those appear as checklists.")
    L.append("- Schedule gaps are computed from the API timeline for the next %d days, in UTC." % meta.get("days", 14))
    L.append("- This tool reads the Users, Teams, Schedules and Notifications configuration APIs itself, so it "
             "stops working against Opsgenie when those retire in %s." % CONFIG_API_RETIREMENT)
    L.append("")
    L.append("## Sources")
    L.append("")
    for title, url in SOURCES:
        L.append("- %s: <%s>" % (title, url))
    L.append("")
    L.append("---")
    L.append("")
    L.append(FOOTER)
    L.append("")
    return "\n".join(L)


def render_json(result: Dict[str, Any], meta: Dict[str, Any]) -> str:
    out = {
        "tool": "opsgenie-cutover-audit",
        "version": __version__,
        "generated_at": meta["now"].strftime("%Y-%m-%dT%H:%M:%SZ"),
        "region": meta.get("region"),
        "demo": bool(meta.get("demo")),
        "end_of_support": EOS_DATE.isoformat(),
        "counts": result["counts"],
        "totals": result["totals"],
        "findings": [f.to_dict() for f in result["findings"]],
        "critical_paths": result["critical_paths"],
        "integration_inventory": result["inventory"],
        "sources": [{"title": t, "url": u} for t, u in SOURCES],
        "not_checked": result["not_checked"],
        "footer": FOOTER,
    }
    return json.dumps(out, indent=2, default=str)


# --------------------------------------------------------------------------- #
# Demo data (entirely fictional)
# --------------------------------------------------------------------------- #


def _iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _demo_timeline(kind: str, now: dt.datetime, days: int = 14) -> Dict[str, Any]:
    start = now.replace(minute=0, second=0, microsecond=0) - dt.timedelta(days=1)
    end = start + dt.timedelta(days=days + 2)
    periods: List[Dict[str, Any]] = []

    def add(s: dt.datetime, e: dt.datetime, who: str) -> None:
        periods.append({"startDate": _iso(s), "endDate": _iso(e), "type": "default",
                        "recipient": {"type": "user", "name": who}})

    if kind == "full":
        cur, n = start, 0
        while cur < end:
            add(cur, min(cur + dt.timedelta(days=7), end), ("alice@example.com", "dave@example.com")[n % 2])
            cur += dt.timedelta(days=7)
            n += 1
    elif kind == "business_hours":
        day = start.replace(hour=0)
        while day < end:
            if day.weekday() < 5:
                add(day + dt.timedelta(hours=9), day + dt.timedelta(hours=17), "erin@example.com")
            day += dt.timedelta(days=1)
    elif kind == "handoff_gap":
        gap_start = start + dt.timedelta(days=5)
        add(start, gap_start, "carol@example.com")
        add(gap_start + dt.timedelta(hours=8), end, "dave@example.com")
    return {"startDate": _iso(start), "endDate": _iso(end),
            "finalTimeline": {"rotations": [{"id": "rot-" + kind, "name": kind, "periods": periods}]}}


def demo_snapshot(now: dt.datetime) -> Dict[str, Any]:
    """A small fictional account with one example of every problem the checks look for."""
    snap = empty_snapshot()

    def team(tid, name):
        return {"id": tid, "name": name}

    snap["teams"] = [team("t-platform", "Platform"), team("t-payments", "Payments"), team("t-data", "Data"),
                     team("t-mobile", "Mobile"), team("t-legacy", "Legacy Ops")]

    def user(uid, username, full, blocked=False):
        return {"id": uid, "username": username, "fullName": full, "blocked": blocked, "role": {"name": "User"}}

    snap["users"] = [
        user("u-alice", "alice@example.com", "Alice Example"),
        user("u-bob", "bob@example.com", "Bob Example"),
        user("u-carol", "carol@example.com", "Carol Example"),
        user("u-dave", "dave@example.com", "Dave Example"),
        user("u-erin", "erin@example.com", "Erin Example"),
        user("u-frank", "frank@example.com", "Frank Example"),
        user("u-gina", "gina@example.com", "Gina Example", blocked=True),
    ]

    def step(method):
        return {"contact": {"method": method, "to": "redacted"}, "enabled": True, "sendAfter": {"timeAmount": 0}}

    def nrule(rid, steps, enabled=True):
        return {"id": rid, "name": "New alert", "actionType": "create-alert", "enabled": enabled, "steps": steps}

    snap["notification_rules"] = {
        "u-alice": [nrule("nr-a1", [step("mobile"), step("sms"), step("voice")])],
        "u-bob": [nrule("nr-b1", [step("email")])],
        "u-carol": [],
        "u-dave": [nrule("nr-d1", [step("mobile"), step("voice")])],
        "u-erin": [nrule("nr-e1", [step("sms"), step("email")])],
        "u-frank": [nrule("nr-f1", [step("sms")], enabled=False)],
    }
    snap["contacts"] = {
        "u-alice": [{"method": "email", "status": {"enabled": True}}, {"method": "sms", "status": {"enabled": True}}],
        "u-bob": [{"method": "email", "status": {"enabled": True}}],
        "u-carol": [{"method": "email", "status": {"enabled": True}}],
        "u-dave": [{"method": "voice", "status": {"enabled": True}}],
        "u-erin": [{"method": "sms", "status": {"enabled": True}}],
        "u-frank": [{"method": "sms", "status": {"enabled": True}}],
    }

    def part(uid, username):
        return {"type": "user", "id": uid, "username": username}

    def rot(rid, participants, **kw):
        r = {"id": rid, "name": rid, "type": "weekly", "length": 1,
             "startDate": _iso(now - dt.timedelta(days=90)), "participants": participants}
        r.update(kw)
        return r

    snap["schedules"] = [
        {"id": "s-platform", "name": "Platform_schedule", "enabled": True, "ownerTeam": team("t-platform", "Platform"),
         "rotations": [rot("platform-weekly", [part("u-alice", "alice@example.com"), part("u-dave", "dave@example.com")])]},
        {"id": "s-payments", "name": "Payments_schedule", "enabled": True, "ownerTeam": team("t-payments", "Payments"),
         "rotations": [rot("payments-business-hours",
                           [part("u-erin", "erin@example.com"), part("u-bob", "bob@example.com")],
                           timeRestriction={"type": "weekday-and-time-of-day"})]},
        {"id": "s-data", "name": "Data_schedule", "enabled": True, "ownerTeam": team("t-data", "Data"),
         "rotations": [rot("data-weekly", [])]},
        {"id": "s-mobile", "name": "Mobile_schedule", "enabled": True, "ownerTeam": team("t-mobile", "Mobile"),
         "rotations": []},
        {"id": "s-legacy", "name": "LegacyOps_schedule", "enabled": True, "ownerTeam": team("t-legacy", "Legacy Ops"),
         "rotations": [rot("legacy-daily", [part("u-carol", "carol@example.com"), part("u-dave", "dave@example.com")])]},
    ]
    snap["timelines"] = {
        "s-platform": _demo_timeline("full", now),
        "s-payments": _demo_timeline("business_hours", now),
        "s-legacy": _demo_timeline("handoff_gap", now),
    }

    def erule(rtype, rid, name, delay=0):
        rec = {"type": rtype, "id": rid, ("username" if rtype == "user" else "name"): name}
        return {"condition": "if-not-acked", "notifyType": "default",
                "delay": {"timeAmount": delay, "timeUnit": "minutes"}, "recipient": rec}

    snap["escalations"] = [
        {"id": "esc-platform", "name": "Platform_escalation", "ownerTeam": team("t-platform", "Platform"),
         "rules": [erule("schedule", "s-platform", "Platform_schedule"),
                   erule("user", "u-alice", "alice@example.com", 15)]},
        {"id": "esc-payments", "name": "Payments_escalation", "ownerTeam": team("t-payments", "Payments"),
         "rules": [erule("schedule", "s-payments", "Payments_schedule"),
                   erule("user", "u-gone", "former.employee@example.com", 10)]},
        {"id": "esc-data", "name": "Data_escalation", "ownerTeam": team("t-data", "Data"),
         "rules": [erule("schedule", "s-data", "Data_schedule"), erule("team", "t-old-dba", "Old-DBA", 30)]},
    ]

    def cond(value):
        return {"field": "priority", "operation": "equals", "expectedValue": value, "not": False}

    def rrule(rid, name, notify_type, nid, nname, default=False, conds=None, tr=None):
        r = {"id": rid, "name": name, "isDefault": default, "order": 0,
             "criteria": {"type": "match-any-condition", "conditions": conds} if conds else {"type": "match-all"},
             "notify": {"type": notify_type, "id": nid, "name": nname}}
        if tr:
            r["timeRestriction"] = tr
        return r

    snap["routing_rules"] = {
        "t-platform": [
            rrule("rr-p1", "P1 to escalation", "escalation", "esc-platform", "Platform_escalation", conds=[cond("P1")]),
            rrule("rr-pd", "Default Rule", "schedule", "s-platform", "Platform_schedule", default=True),
        ],
        "t-payments": [
            rrule("rr-y1", "P1/P2 to escalation", "escalation", "esc-payments", "Payments_escalation",
                  conds=[cond("P1"), cond("P2")]),
            rrule("rr-yd", "Default Rule", "schedule", "s-payments", "Payments_schedule", default=True,
                  tr={"type": "weekday-and-time-of-day"}),
        ],
        "t-data": [
            rrule("rr-d2", "P2 to escalation", "escalation", "esc-data", "Data_escalation", conds=[cond("P2")]),
            rrule("rr-dd", "Default Rule", "escalation", "esc-old-data", "Data_escalation_v1", default=True),
        ],
        "t-mobile": [],
        "t-legacy": [{"id": "rr-ld", "name": "Default Rule", "isDefault": True, "order": 0,
                      "criteria": {"type": "match-all"}, "notify": {"type": "none"}}],
    }

    def integ(iid, name, itype, team_id, enabled=True, **kw):
        d = {"id": iid, "name": name, "type": itype, "teamId": team_id, "enabled": enabled}
        d.update(kw)
        return d

    snap["integrations"] = [
        integ("i-datadog", "Datadog", "Datadog", "t-platform"),
        integ("i-prom", "Prometheus", "Prometheus", "t-platform"),
        integ("i-grafana", "Grafana", "Grafana", "t-platform"),
        integ("i-deploybot", "deploy-bot", "API", "t-platform", allowConfigurationAccess=True),
        integ("i-billing-email", "billing-alerts", "Email", "t-payments"),
        integ("i-payments-api", "payments-api", "API", "t-payments", allowConfigurationAccess=False),
        integ("i-cloudwatch", "CloudWatch", "CloudWatch", "t-data"),
        integ("i-mobile-email", "crash-reports", "Email", "t-mobile"),
        integ("i-nagios", "Old Nagios", "Nagios", "t-legacy", enabled=False),
        integ("i-zabbix", "Zabbix", "Zabbix", None),
        integ("i-splunk", "Legacy Splunk", "Splunk", "t-deleted"),
        integ("i-slack", "#incidents Slack", "Slack", "t-platform"),
        integ("i-msteams", "Payments on-call (Teams)", "MicrosoftTeamsV2", "t-payments"),
        integ("i-hotline", "Payments support hotline", "IncomingCall", "t-payments"),
        integ("i-jsd", "Payments service desk", "JiraServiceDesk", "t-payments"),
        integ("i-webhook", "ops-automation webhook", "Webhook", "t-platform"),
        integ("i-mattermost", "Old Mattermost", "Mattermost", "t-legacy", enabled=False),
    ]
    snap["integration_actions"] = {
        "i-datadog": {
            "create": [{"name": "Create alert", "filter": {
                "conditionMatchType": "match-all-conditions",
                "conditions": [{"field": "tags", "operation": "contains", "expectedValue": "env:prod"}]}}],
            "ignore": [{"name": "Ignore synthetics", "filter": {
                "conditionMatchType": "match-any-condition",
                "conditions": [{"field": "message", "operation": "contains", "expectedValue": "[synthetics]"}]}}],
        },
        "i-billing-email": {
            "create": [{"name": "Create alert", "filter": {
                "conditionMatchType": "match-all-conditions",
                "conditions": [{"field": "subject", "operation": "contains", "expectedValue": "CRITICAL"}]}}],
        },
        "i-prom": {"create": [{"name": "Create alert", "filter": {"conditionMatchType": "match-all"}}]},
    }
    snap["heartbeats"] = [
        {"name": "nightly-backup", "enabled": True, "expired": False, "interval": 1, "intervalUnit": "days",
         "ownerTeam": team("t-data", "Data"), "alertPriority": "P3"},
        {"name": "etl-pipeline", "enabled": True, "expired": False, "interval": 30, "intervalUnit": "minutes",
         "ownerTeam": team("t-data", "Data"), "alertPriority": "P2"},
        {"name": "payment-reconciler", "enabled": True, "expired": False, "interval": 15, "intervalUnit": "minutes",
         "alertPriority": "P1"},
        {"name": "cron-cleanup", "enabled": False, "expired": True, "interval": 1, "intervalUnit": "hours",
         "ownerTeam": {}, "alertPriority": "P4"},
    ]
    snap["services"] = [{"id": "svc-checkout", "name": "Checkout", "teamId": "t-payments"},
                        {"id": "svc-search", "name": "Search", "teamId": "t-platform"}]
    snap["service_incident_rules"] = {"svc-checkout": [{"id": "ir-1"}, {"id": "ir-2"}], "svc-search": []}
    snap["maintenance"] = [{"id": "m-1", "status": "planned", "description": "Quarterly DB failover test",
                            "time": {"type": "schedule", "startDate": _iso(now + dt.timedelta(days=20)),
                                     "endDate": _iso(now + dt.timedelta(days=20, hours=4))}}]
    snap["alert_policies"] = [
        {"id": "ap-1", "name": "Suppress staging noise", "type": "alert", "enabled": True, "_scope": "global"},
        {"id": "ap-2", "name": "Add runbook link", "type": "alert", "enabled": True, "_scope": "global"},
        {"id": "ap-3", "name": "Tag PCI alerts", "type": "alert", "enabled": True, "_scope": "Payments"},
    ]
    snap["notification_policies"] = [
        {"id": "np-1", "name": "Delay P4/P5 overnight", "type": "notification", "enabled": True, "_scope": "Platform"},
        {"id": "np-2", "name": "Auto-restart unacked", "type": "notification", "enabled": False, "_scope": "Payments"},
    ]
    snap["not_checked"] = [{"area": "Integration actions/filters (example)",
                            "reason": "demo only: shows how areas the key cannot read are reported", "count": 1}]
    return snap


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="opsgenie_cutover_audit.py",
        description=("Read-only pre-migration audit of an Opsgenie account. Reads the API key from the "
                     "OPSGENIE_API_KEY environment variable and makes GET requests only."),
    )
    p.add_argument("--eu", action="store_true", help="use the EU API host (api.eu.opsgenie.com)")
    p.add_argument("--demo", action="store_true", help="run on built-in fake data; no API key or network needed")
    p.add_argument("-o", "--output", default=DEFAULT_OUTPUT, help="Markdown report path (default: %(default)s)")
    p.add_argument("--json", nargs="?", const=DEFAULT_JSON, default=None, metavar="PATH",
                   help="also write a JSON report (default path: %s)" % DEFAULT_JSON)
    p.add_argument("--days", type=int, default=14, help="schedule gap look-ahead in days (default: %(default)s)")
    p.add_argument("--skip-user-details", action="store_true",
                   help="skip per-user notification rule and contact calls (faster on large accounts)")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def main(argv: Optional[List[str]] = None, now: Optional[dt.datetime] = None) -> int:
    args = build_parser().parse_args(argv)
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    log = (lambda m: None) if args.quiet else (lambda m: print(m, file=sys.stderr))
    region = "EU (api.eu.opsgenie.com)" if args.eu else "US (api.opsgenie.com)"

    if not 1 <= args.days <= 90:
        print("error: --days must be between 1 and 90", file=sys.stderr)
        return 2

    if args.demo:
        log("Demo mode: using built-in fake data. No network calls are made.")
        snap = demo_snapshot(now)
        region = "demo"
    else:
        key = os.environ.get("OPSGENIE_API_KEY", "").strip()
        if not key:
            print("error: set OPSGENIE_API_KEY to a read-only Opsgenie API key, or run with --demo.\n"
                  "The key is read from the environment only, so it never lands in your shell history.",
                  file=sys.stderr)
            return 2
        client = OpsgenieClient(key, eu=args.eu, log=log)
        try:
            snap = collect_live(client, now, days=args.days, user_details=not args.skip_user_details, log=log)
        except AuthError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 3
        log("Done reading (%d GET requests)." % client.request_count)

    result = run_checks(snap, now, args.days)
    meta = {"now": now, "region": region, "demo": args.demo, "days": args.days}
    with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(result, meta))
    log("Wrote %s" % args.output)
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_json(result, meta))
        log("Wrote %s" % args.json)
    c = result["counts"]
    log("Findings: %d critical, %d high, %d medium, %d low, %d info. Not checked: %d area(s)."
        % (c["critical"], c["high"], c["medium"], c["low"], c["info"], len(result["not_checked"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
