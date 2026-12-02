"""Unit tests for opsgenie_cutover_audit. Run: python -m unittest -v"""

import datetime as dt
import io
import json
import os
import tempfile
import unittest
import urllib.error

import opsgenie_cutover_audit as oca

NOW = dt.datetime(2026, 12, 1, 9, 0, tzinfo=dt.timezone.utc)


def demo():
    return oca.demo_snapshot(NOW)


def titles(findings):
    return [f.title for f in findings]


def rows_col(findings, col=0):
    return {r[col] for f in findings for r in f.rows}


class TestHeartbeats(unittest.TestCase):
    def test_every_heartbeat_needs_api_token_pinger(self):
        fs = oca.check_heartbeats(demo())
        f = [x for x in fs if "API-token" in x.title][0]
        self.assertEqual(f.severity, "high")
        self.assertIn("JSDCLOUD-18241", f.explanation)
        self.assertIn("read:ops-config", f.explanation)
        self.assertIn("write:ops-config", f.explanation)
        self.assertIn("GenieKey", f.explanation)
        self.assertEqual({r[0] for r in f.rows},
                         {"nightly-backup", "etl-pipeline", "payment-reconciler", "cron-cleanup"})
        self.assertEqual(f.rows[0][0], "payment-reconciler")  # enabled P1 first

    def test_no_owner_is_verify_not_a_skip_claim(self):
        fs = oca.check_heartbeats(demo())
        f = [x for x in fs if "no owner team" in x.title][0]
        self.assertEqual(f.label, "verify in your account")
        self.assertEqual(f.severity, "medium")
        self.assertEqual({r[0] for r in f.rows}, {"payment-reconciler"})  # disabled cron-cleanup excluded
        for x in fs:
            self.assertNotIn("skip", x.explanation.lower())
            self.assertNotEqual(x.label, "reported")

    def test_owned_heartbeats_not_flagged_as_ownerless(self):
        names = rows_col([f for f in oca.check_heartbeats(demo()) if "no owner" in f.title])
        self.assertNotIn("nightly-backup", names)
        self.assertNotIn("etl-pipeline", names)

    def test_empty_list_means_no_findings(self):
        snap = demo()
        snap["heartbeats"] = []
        self.assertEqual(oca.check_heartbeats(snap), [])

    def test_not_read_means_no_findings(self):
        snap = demo()
        snap["heartbeats"] = None
        self.assertEqual(oca.check_heartbeats(snap), [])


class TestIntegrationKind(unittest.TestCase):
    def test_classification(self):
        cases = {
            "Slack": "Chat", "SlackApp": "Chat", "MicrosoftTeams": "Chat", "MicrosoftTeamsV2": "Chat",
            "HangoutsChat": "Chat", "Mattermost": "Chat", "IncomingCall": "Incoming call",
            "Email": "Email intake", "API": "API intake", "Webhook": "Outgoing/bidirectional",
            "JiraServiceDesk": "Outgoing/bidirectional", "ServiceNow": "Outgoing/bidirectional",
            "Datadog": "Tool integration", "Prometheus": "Tool integration",
        }
        for t, kind in cases.items():
            self.assertEqual(oca.integration_kind({"type": t}), kind, t)


class TestChatAndCalls(unittest.TestCase):
    def test_chat_integrations_high_with_duplicate_warning(self):
        fs = oca.check_chat_integrations(demo())
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.severity, "high")
        self.assertIn("duplicate", f.explanation)
        self.assertEqual({r[0] for r in f.rows}, {"#incidents Slack", "Payments on-call (Teams)"})
        self.assertNotIn("Old Mattermost", rows_col(fs))  # disabled

    def test_incoming_call_is_critical(self):
        fs = oca.check_incoming_call(demo())
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "critical")
        self.assertIn("Twilio", fs[0].title)
        self.assertEqual({r[0] for r in fs[0].rows}, {"Payments support hotline"})

    def test_no_chat_or_calls_no_findings(self):
        snap = demo()
        snap["integrations"] = [i for i in snap["integrations"]
                                if oca.integration_kind(i) not in ("Chat", "Incoming call")]
        self.assertEqual(oca.check_chat_integrations(snap), [])
        self.assertEqual(oca.check_incoming_call(snap), [])


class TestActionsAndRules(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_actions_and_rules(demo())

    def test_incident_rules_recreate_as_automation(self):
        f = [x for x in self.findings if "incident rules" in x.title][0]
        self.assertEqual(f.severity, "high")
        self.assertIn("Automation", f.title)
        self.assertEqual(f.rows, [["Checkout", "2", "Payments"]])

    def test_outgoing_integrations_verify(self):
        f = [x for x in self.findings if "outgoing" in x.title][0]
        self.assertEqual(f.severity, "medium")
        self.assertEqual(f.label, "verify in your account")
        self.assertEqual({r[0] for r in f.rows}, {"Payments service desk", "ops-automation webhook"})

    def test_actions_checklist_item(self):
        f = [x for x in self.findings if "Opsgenie actions" in x.title][0]
        self.assertEqual(f.rows, [])
        self.assertIn("Automation", f.explanation)


class TestIntegrations(unittest.TestCase):
    def setUp(self):
        self.findings, self.inventory = oca.check_integrations(demo())

    def test_api_and_email_keep_working(self):
        f = [x for x in self.findings if "keep working on JSM" in x.title][0]
        self.assertEqual(f.severity, "medium")
        self.assertIn("*.opsgenie.net", f.explanation)
        self.assertIn("api.eu.opsgenie.com", f.explanation)
        self.assertEqual({r[0] for r in f.rows}, {"deploy-bot", "billing-alerts", "payments-api", "crash-reports"})

    def test_disabled(self):
        f = [x for x in self.findings if "disabled" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"Old Nagios", "Old Mattermost"})

    def test_unused_or_orphaned(self):
        f = [x for x in self.findings if "unused" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"Zabbix", "Legacy Splunk", "crash-reports"})
        self.assertEqual(f.label, "verify in your account")

    def test_inventory_excludes_disabled_and_has_plans(self):
        names = {x["name"] for x in self.inventory}
        self.assertNotIn("Old Nagios", names)
        self.assertEqual(len(names), 15)
        by_name = {x["name"]: x for x in self.inventory}
        self.assertIn("Twilio", by_name["Payments support hotline"]["on_jsm"])
        self.assertIn("keeps working", by_name["billing-alerts"]["on_jsm"])
        self.assertIn("repoint", by_name["deploy-bot"]["if_leaving_atlassian"])


class TestRouting(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_team_routing(demo(), NOW)

    def test_team_without_rules(self):
        f = [x for x in self.findings if "no routing rules" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"Mobile"})

    def test_missing_escalation_is_critical(self):
        f = [x for x in self.findings if x.severity == "critical"][0]
        self.assertIn(["Data", "Default Rule", "escalation 'Data_escalation_v1'", "does not exist"], f.rows)

    def test_notify_none(self):
        f = [x for x in self.findings if "notify no one" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"Legacy Ops"})

    def test_healthy_team_not_flagged(self):
        self.assertNotIn("Platform", rows_col(self.findings))


class TestEscalations(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_escalations(demo(), NOW)

    def test_fully_broken_is_critical(self):
        f = [x for x in self.findings if x.severity == "critical"][0]
        self.assertEqual({r[0] for r in f.rows}, {"Data_escalation"})

    def test_deleted_user(self):
        f = [x for x in self.findings if x.severity == "high"][0]
        self.assertEqual(f.rows[0][0], "Payments_escalation")
        self.assertIn("user not found", f.rows[0][4])

    def test_healthy_escalation_not_flagged(self):
        self.assertNotIn("Platform_escalation", rows_col(self.findings))


class TestSchedules(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_schedules(demo(), NOW, 14)

    def test_empty_schedules(self):
        f = [x for x in self.findings if "no rotations or no participants" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"Data_schedule", "Mobile_schedule"})

    def test_gaps(self):
        f = [x for x in self.findings if "gaps" in x.title][0]
        names = {r[0] for r in f.rows}
        self.assertEqual(names, {"Payments_schedule", "LegacyOps_schedule"})
        legacy = [r for r in f.rows if r[0] == "LegacyOps_schedule"][0]
        self.assertEqual(legacy[1], "1")
        self.assertEqual(legacy[2], "8.0 h")

    def test_timeline_gap_math(self):
        s = NOW
        tl = {"finalTimeline": {"rotations": [{"periods": [
            {"startDate": "2026-12-01T09:00:00Z", "endDate": "2026-12-01T12:00:00Z", "recipient": {"type": "user"}},
            {"startDate": "2026-12-01T11:00:00.000Z", "endDate": "2026-12-01T14:00:00Z", "recipient": {"type": "user"}},
            {"startDate": "2026-12-01T15:00:00Z", "endDate": "2026-12-01T18:00:00Z", "recipient": {"type": "none"}},
        ]}]}}
        gaps = oca.timeline_gaps(tl, s, s + dt.timedelta(hours=10))
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0][0].hour, 14)
        self.assertEqual(gaps[0][1].hour, 19)


class TestUsers(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_users(demo())

    def test_on_call_without_rules(self):
        f = [x for x in self.findings if "on-call user(s) have no notification rules" in x.title][0]
        self.assertEqual(f.rows, [["carol@example.com", "on call"]])

    def test_email_only(self):
        f = [x for x in self.findings if "only by email" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"bob@example.com"})
        self.assertEqual(f.severity, "high")

    def test_email_plus_sms_is_fine_and_blocked_users_skipped(self):
        names = rows_col(self.findings)
        self.assertNotIn("erin@example.com", names)
        self.assertNotIn("gina@example.com", names)

    def test_disabled_rule(self):
        f = [x for x in self.findings if "no enabled rule" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"frank@example.com"})


class TestContactUpdates(unittest.TestCase):
    def setUp(self):
        self.findings = oca.check_contact_updates(demo())

    def test_jira_mobile_app_and_vcard(self):
        f = [x for x in self.findings if "Jira Cloud mobile app" in x.title][0]
        self.assertEqual(f.severity, "info")
        self.assertIn("vCard", f.explanation)
        app_only = {r[0] for r in f.rows if r[2] == "Opsgenie app only"}
        self.assertEqual(app_only, {"alice@example.com", "dave@example.com"})
        self.assertIn("erin@example.com", {r[0] for r in f.rows})  # SMS user: vCard
        self.assertNotIn("bob@example.com", {r[0] for r in f.rows})  # email only
        self.assertNotIn("gina@example.com", {r[0] for r in f.rows})  # blocked

    def test_sso_item(self):
        f = [x for x in self.findings if "Atlassian Guard" in x.title][0]
        self.assertEqual(f.severity, "info")


class TestConfigApi(unittest.TestCase):
    def test_checklist_always_present(self):
        snap = oca.empty_snapshot()
        fs = oca.check_config_api(snap)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.severity, "info")
        self.assertIn("April 2027", f.title)
        for api in ("Users", "Teams", "Schedules", "Notifications"):
            self.assertIn(api, f.explanation)
        grep = {r[0] for r in f.rows}
        self.assertIn("opsgenie.com/v2/users", grep)
        self.assertIn("opsgenie.com/v2/teams", grep)
        self.assertIn("opsgenie.com/v2/schedules", grep)
        self.assertIn("/notification-rules", grep)

    def test_api_keys_with_config_access(self):
        fs = oca.check_config_api(demo())
        f = [x for x in fs if "configuration access" in x.title][0]
        self.assertEqual({r[0] for r in f.rows}, {"deploy-bot"})


class TestAutoSynced(unittest.TestCase):
    def test_policies_and_filters_are_auto_synced(self):
        fs = oca.check_auto_synced(demo())
        by_title = {f.title: f for f in fs}
        for t in ("3 alert policy(ies)", "2 notification policy(ies)", "3 integration action(s) with alert filters"):
            self.assertIn(t, by_title)
            self.assertEqual(by_title[t].label, "auto-syncs to JSM")
            self.assertEqual(by_title[t].severity, "low")
        self.assertTrue(all(f.severity in ("low", "info") for f in fs))
        # match-all filter on Prometheus is not a filter to rebuild
        self.assertNotIn("Prometheus", rows_col(fs))
        # incident rules moved to check 4
        self.assertFalse(any("incident rules" in f.title for f in fs))


class TestCriticalPaths(unittest.TestCase):
    def test_top_ten_ordering(self):
        paths = oca.critical_paths(demo(), NOW)
        self.assertLessEqual(len(paths), 10)
        self.assertIn("P1 to escalation", paths[0]["path"])
        self.assertEqual(paths[0]["status"], "ok")
        statuses = {p["status"] for p in paths}
        self.assertIn("BROKEN: escalation missing", statuses)
        self.assertIn("BROKEN: escalation pages no one", statuses)
        self.assertTrue(any("payment-reconciler" in p["path"] for p in paths))
        call = [p for p in paths if p["path"].startswith("Phone call to")]
        self.assertEqual(len(call), 1)
        self.assertIn("Twilio", call[0]["status"])
        hb = [p for p in paths if p["path"].startswith("Heartbeat")]
        self.assertTrue(all("API-token" in p["status"] for p in hb))
        # chat and outgoing integrations are not counted as alert sources
        self.assertFalse(any("Slack" in p["path"] or "webhook" in p["path"] for p in paths))
        scores = [p["score"] for p in paths]
        self.assertEqual(scores, sorted(scores, reverse=True))


class TestReport(unittest.TestCase):
    def test_markdown_and_json(self):
        res = oca.run_checks(demo(), NOW)
        meta = {"now": NOW, "region": "demo", "demo": True, "days": 14}
        md = oca.render_markdown(res, meta)
        self.assertTrue(md.rstrip().endswith(oca.FOOTER))
        self.assertIn("https://aspectiqops.com/readiness-check", oca.FOOTER)
        self.assertIn("https://aspectiqops.com/cutover-check", oca.FOOTER)
        self.assertIn("April 5, 2027 (125 days", md)
        self.assertNotIn("_(reported)_", md)
        self.assertNotIn("reported to skip", md)
        self.assertIn("_(manual work)_", md)
        self.assertIn("_(auto-syncs to JSM)_", md)
        self.assertIn("## What moves by itself, and what does not", md)
        self.assertIn("## Sources", md)
        self.assertIn("JSDCLOUD-18241", md)
        for _, url in oca.SOURCES:
            self.assertIn(url, md)
        for n in range(1, 12):
            self.assertIn("### %d. " % n, md)
        data = json.loads(oca.render_json(res, meta))
        self.assertEqual(data["counts"]["critical"], 3)
        self.assertEqual(len(data["critical_paths"]), 10)
        self.assertEqual(len(data["integration_inventory"]), 15)
        self.assertEqual(len(data["sources"]), 3)

    def test_cli_demo_writes_files(self):
        with tempfile.TemporaryDirectory() as d:
            md, js = os.path.join(d, "r.md"), os.path.join(d, "r.json")
            rc = oca.main(["--demo", "-q", "-o", md, "--json", js], now=NOW)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.getsize(md) > 1000)
            with open(js, encoding="utf-8") as fh:
                self.assertTrue(json.load(fh)["demo"])

    def test_cli_without_key_fails_cleanly(self):
        old = os.environ.pop("OPSGENIE_API_KEY", None)
        try:
            with tempfile.TemporaryDirectory() as d:
                self.assertEqual(oca.main(["-q", "-o", os.path.join(d, "r.md")]), 2)
        finally:
            if old is not None:
                os.environ["OPSGENIE_API_KEY"] = old


# --------------------------------------------------------------------------- #
# Read-only enforcement, retries and graceful degradation
# --------------------------------------------------------------------------- #


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        assert req.get_method() == "GET"
        assert req.data is None
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return _Resp(json.dumps(item).encode())


def http_error(code, retry_after=None):
    hdrs = {"Retry-After": retry_after} if retry_after is not None else {}
    return urllib.error.HTTPError("https://api.opsgenie.com/x", code, "err", hdrs, None)


class TestClient(unittest.TestCase):
    def test_non_get_refused(self):
        c = oca.OpsgenieClient("k", opener=FakeOpener([]))
        for m in ("POST", "PUT", "PATCH", "DELETE"):
            with self.assertRaises(oca.ReadOnlyViolation):
                c._request(m, "https://api.opsgenie.com/v2/teams")

    def test_other_host_refused(self):
        c = oca.OpsgenieClient("k", opener=FakeOpener([]))
        with self.assertRaises(oca.ReadOnlyViolation):
            c._request("GET", "https://evil.example.com/v2/teams")
        with self.assertRaises(oca.ReadOnlyViolation):
            c._request("GET", "http://api.opsgenie.com/v2/teams")

    def test_request_body_refused(self):
        req = oca._GetOnlyRequest("https://api.opsgenie.com/v2/teams", {})
        with self.assertRaises(oca.ReadOnlyViolation):
            req.data = b"{}"

    def test_eu_host(self):
        op = FakeOpener([{"data": []}])
        c = oca.OpsgenieClient("k", eu=True, opener=op)
        c.get_all("/v2/teams")
        self.assertTrue(op.requests[0].full_url.startswith("https://api.eu.opsgenie.com/"))
        self.assertEqual(op.requests[0].get_header("Authorization"), "GenieKey k")

    def test_429_backoff_then_success(self):
        sleeps = []
        op = FakeOpener([http_error(429, "0.5"), http_error(429), {"data": [{"id": 1}]}])
        c = oca.OpsgenieClient("k", opener=op, sleep=sleeps.append)
        self.assertEqual(c.get_all("/v2/teams"), [{"id": 1}])
        self.assertEqual(sleeps, [0.5, 2.0])

    def test_pagination_follows_next_on_same_host(self):
        op = FakeOpener([
            {"data": [{"id": 1}], "paging": {"next": "https://api.opsgenie.com/v2/users?offset=1"}},
            {"data": [{"id": 2}], "paging": {}},
        ])
        c = oca.OpsgenieClient("k", opener=op)
        self.assertEqual([u["id"] for u in c.get_all("/v2/users")], [1, 2])

    def test_pagination_to_foreign_host_refused(self):
        op = FakeOpener([{"data": [], "paging": {"next": "https://elsewhere.example.com/v2/users?offset=1"}}])
        c = oca.OpsgenieClient("k", opener=op)
        with self.assertRaises(oca.ReadOnlyViolation):
            c.get_all("/v2/users")

    def test_403_is_endpoint_unavailable(self):
        c = oca.OpsgenieClient("k", opener=FakeOpener([http_error(403)]))
        with self.assertRaises(oca.EndpointUnavailable) as cm:
            c.get_all("/v2/policies/alert")
        self.assertEqual(cm.exception.status, 403)


class FakeClient:
    """Serves the demo snapshot through the client interface, failing chosen paths."""

    def __init__(self, fail_prefixes=(), status=403):
        self.snap = demo()
        self.fail_prefixes = fail_prefixes
        self.status = status
        self.request_count = 0

    def _check(self, path):
        self.request_count += 1
        for p in self.fail_prefixes:
            if path.startswith(p):
                raise oca.EndpointUnavailable(path, oca._reason_for(self.status), self.status)

    def get_all(self, path, params=None, data_key=None):
        self._check(path)
        s = self.snap
        if path == "/v2/teams":
            return s["teams"]
        if path == "/v2/heartbeats":
            return s["heartbeats"]
        if path == "/v2/integrations":
            return s["integrations"]
        if path == "/v2/escalations":
            return s["escalations"]
        if path == "/v2/schedules":
            return s["schedules"]
        if path == "/v2/users":
            return s["users"]
        if path == "/v1/services":
            return s["services"]
        if path == "/v1/maintenance":
            return s["maintenance"]
        if path.startswith("/v2/teams/") and path.endswith("/routing-rules"):
            return s["routing_rules"][path.split("/")[3]]
        if path.startswith("/v2/policies/"):
            return []
        if path.startswith("/v1/services/"):
            return s["service_incident_rules"].get(path.split("/")[3], [])
        if path.endswith("/notification-rules"):
            return s["notification_rules"].get(path.split("/")[3], [])
        if path.endswith("/contacts"):
            return s["contacts"].get(path.split("/")[3], [])
        return []

    def get_data(self, path, params=None):
        self._check(path)
        if path.endswith("/timeline"):
            return self.snap["timelines"].get(path.split("/")[3])
        if path.startswith("/v2/integrations/"):
            return self.details.get(path.split("/")[3])
        return None

    details = {}


class TestCollect(unittest.TestCase):
    def test_collect_matches_demo_findings(self):
        snap = oca.collect_live(FakeClient(), NOW)
        res = oca.run_checks(snap, NOW)
        self.assertEqual(res["counts"]["critical"], 3)
        self.assertEqual(res["not_checked"], [])

    def test_api_integration_details_merged(self):
        fc = FakeClient()
        for i in fc.snap["integrations"]:
            i.pop("allowConfigurationAccess", None)
        fc.details = {"i-deploybot": {"id": "i-deploybot", "allowConfigurationAccess": True},
                      "i-payments-api": {"id": "i-payments-api", "allowConfigurationAccess": False}}
        snap = oca.collect_live(fc, NOW)
        by_id = {i["id"]: i for i in snap["integrations"]}
        self.assertTrue(by_id["i-deploybot"]["allowConfigurationAccess"])
        self.assertFalse(by_id["i-payments-api"]["allowConfigurationAccess"])
        self.assertNotIn("allowConfigurationAccess", by_id["i-datadog"])  # only API integrations are read

    def test_api_integration_details_forbidden_is_not_checked(self):
        fc = FakeClient(fail_prefixes=("/v2/integrations/i-",))
        for i in fc.snap["integrations"]:
            i.pop("allowConfigurationAccess", None)
        snap = oca.collect_live(fc, NOW)
        areas = {e["area"] for e in snap["not_checked"]}
        self.assertIn("Integration details (configuration access)", areas)

    def test_unavailable_endpoint_recorded_as_not_checked(self):
        snap = oca.collect_live(FakeClient(fail_prefixes=("/v2/escalations", "/v2/policies")), NOW)
        self.assertIsNone(snap["escalations"])
        areas = {e["area"] for e in snap["not_checked"]}
        self.assertIn("Escalations", areas)
        self.assertIn("Notification policies", areas)
        res = oca.run_checks(snap, NOW)
        self.assertEqual([f for f in res["findings"] if f.check == 7], [])
        self.assertEqual(res["totals"]["Escalations"], "not checked")

    def test_401_on_first_call_is_auth_error(self):
        with self.assertRaises(oca.AuthError):
            oca.collect_live(FakeClient(fail_prefixes=("/v2/teams",), status=401), NOW)


if __name__ == "__main__":
    unittest.main()
