# opsgenie-cutover-audit

A free, read-only audit you run against your Opsgenie account **before** you migrate. Atlassian auto-syncs almost all Opsgenie configuration to Jira Service Management (JSM) Operations, so this tool concentrates on what does **not** move by itself, and on the broken routing, escalations and schedules that would sync across still broken. It also picks the critical alert paths you should prove end to end before cutover, and says what to repoint if you leave Atlassian for incident.io, PagerDuty or another tool instead.

- One Python file, standard library only (Python 3.9+). Nothing to install.
- Read-only. The code only ever sends HTTP `GET` requests (see [Safety](#safety-read-only-by-design)).
- Runs on your machine. It talks to the Opsgenie API and nothing else.
- Writes a Markdown report, plus JSON if you want it.

See [`sample-report.md`](sample-report.md) for a report built from the built-in demo data.

## Why now

Atlassian has announced that **Opsgenie reaches end of support on April 5, 2027**. Per Atlassian's own posts (see [Sources](#sources)):

- **Auto-syncs to JSM Operations:** users, teams, schedules, escalations, routing rules, notification rules, integrations, policies, heartbeats and services. Anything broken in Opsgenie arrives broken.
- **Keeps working indefinitely:** the alert API at `api.opsgenie.com` / `api.eu.opsgenie.com`, and email integrations at `*.opsgenie.net` addresses.
- **Retires in April 2027:** the configuration APIs (Users, Teams, Schedules, Notifications). Scripts that call them must move to the JSM Ops REST API, which uses different authentication.
- **Needs manual work:** heartbeat pingers (JSM needs an Atlassian account API token with `read:ops-config` and `write:ops-config` scopes; GenieKey auth is not supported, JSDCLOUD-18241), Slack and Microsoft Teams chat integrations (re-authenticate or copy; a copy causes duplicate chat notifications until the Opsgenie one is turned off), Opsgenie actions and incident rules (recreate as Automation), Opsgenie-provided phone numbers for incoming call routing (port to Twilio), SSO (Atlassian Guard), the Jira Cloud mobile app as a contact method, and new SMS/voice sender IDs after shutdown.

The sync does the bulk of the copying. The misses are in that last list, and in configuration that is already broken today. This tool finds both while you still have time to fix them.

## What it checks

| # | Check | What gets flagged |
|---|---|---|
| 1 | Heartbeats: ping authentication | **Every** heartbeat, because whatever pings it must switch to Atlassian API-token auth (HIGH, JSDCLOUD-18241). Enabled heartbeats with no owner team (verify in your account who gets the expiry alert after sync). Disabled or expired heartbeats. |
| 2 | Chat integrations | Enabled Slack, Microsoft Teams, Hangouts/Google Chat, Mattermost and similar integrations: manual migration, plus a warning about duplicate chat notifications while both copies are on (HIGH). |
| 3 | Incoming call routing | Incoming call integrations that use an Opsgenie-provided phone number: port to Twilio (CRITICAL if present). |
| 4 | Actions, incident rules, outgoing integrations | Service incident rules: recreate as Automation (HIGH). Opsgenie actions, which the API can't list: check and recreate as Automation (MEDIUM). Outgoing or bidirectional integrations (webhooks, Jira, ServiceNow and similar): verify end to end (MEDIUM). |
| 5 | Alert intake and integration hygiene | API and email intake integrations: they keep working on JSM, and must be repointed only if you leave Atlassian (MEDIUM, a decision). Enabled integrations that look orphaned; disabled integrations. |
| 6 | Team routing | Teams with no routing rules; rules that point to a missing or empty escalation or schedule; rules that notify no one. These sync across as they are. |
| 7 | Escalations | Steps that reference empty schedules or deleted users or teams. Escalations where every step is broken are critical. |
| 8 | Schedules | Schedules with no rotations or no participants, and on-call **gaps in the next 14 days**, computed from each schedule's timeline. |
| 9 | Users, contact methods and sign-in | On-call users with no notification rules, users with no enabled rule for new alerts, users reached **only by email**. Users who should add the Jira Cloud mobile app and save the new SMS/voice sender vCard, flagging those whose only push today is the Opsgenie app (INFO). SSO via Atlassian Guard (INFO). |
| 10 | Config API consumers | API integrations whose keys allow configuration access (MEDIUM). A checklist and the endpoints to grep for in your repos, because anything calling the Users, Teams, Schedules or Notifications APIs must move before April 2027. The tool can't see who calls your account. |
| 11 | Auto-synced configuration | Alert and notification policies, integration filters, time-restricted routing, maintenance windows and services. Marked **auto-syncs to JSM** (spot-check after sync; rebuild only if leaving Atlassian) or **verify in your account**. |
| - | Critical paths | The 10 paths most worth testing end to end, picked heuristically: P1/P2 routing first, then the default routes of teams with the most alert sources, plus incoming call numbers and P1/P2 heartbeats. Each path shows whether it works today. |

Every finding has a severity (critical, high, medium, low, info) and a plain-English explanation of why it matters. The report ends with an integration inventory showing, per integration, what to do if you move to JSM Operations and what to do if you leave Atlassian.

## Try it without a key

```bash
python opsgenie_cutover_audit.py --demo
```

This runs on fictional built-in data, makes no network calls, and writes `opsgenie-cutover-audit.md`.

## Create a read-only API key

Do this in your own account, and check the labels against what you see, because Atlassian changes the UI from time to time:

1. In Opsgenie, go to **Settings > API key management** (you need admin rights).
2. Click **Add new API key** and give it a name such as `cutover-audit-readonly`.
3. Grant **Read** access. Do **not** grant *Create and update* or *Delete*.
4. Some configuration endpoints (teams, schedules, policies, integration details and similar) may also need **Configuration access**. Verify in your account what that right allows. If you leave it off, the tool still runs and marks anything it couldn't read as **not checked**.
5. Copy the key. Delete it once the audit is done.

The script never writes, whatever rights the key has. Still, a read-only key is the right thing to hand any third-party tool.

## Usage

```bash
# macOS / Linux
export OPSGENIE_API_KEY='your-read-only-key'
python3 opsgenie_cutover_audit.py

# Windows PowerShell
$env:OPSGENIE_API_KEY = 'your-read-only-key'
python opsgenie_cutover_audit.py
```

Options:

| Flag | Meaning |
|---|---|
| `--eu` | Use the EU API host `api.eu.opsgenie.com` (for accounts hosted in the EU region). |
| `-o, --output PATH` | Markdown report path. Default `opsgenie-cutover-audit.md`. |
| `--json [PATH]` | Also write JSON. Default path `opsgenie-cutover-audit.json`. |
| `--days N` | Schedule gap look-ahead, 1 to 90 days. Default 14. |
| `--skip-user-details` | Skip per-user notification rule and contact calls. Faster on large accounts, but most of check 9 is skipped. |
| `--demo` | Use built-in fake data. No key needed. |
| `-q, --quiet` | No progress output. |

The key is read only from the `OPSGENIE_API_KEY` environment variable, never from a command-line flag, so it doesn't end up in your shell history.

The tool pages through list endpoints and backs off when the API returns HTTP 429 (rate limited) or 5xx. If an endpoint isn't available to your key or plan, that area is listed under **Not checked** in the report, and the related checks are skipped rather than guessed.

## Safety: read-only by design

- Every request goes through a single method that refuses anything other than `GET`. The request object can't carry a body.
- Requests can only go to the API host you chose (`api.opsgenie.com`, or `api.eu.opsgenie.com` with `--eu`) over HTTPS. Pagination links pointing anywhere else are refused.
- Redirects are never followed, so your key can't be forwarded to another host.
- The unit tests check all of the above.

## Privacy

The tool runs locally. It sends nothing anywhere except your own read requests to the Opsgenie API. It has no telemetry or analytics, and it doesn't phone home. The report is written to your disk and goes nowhere unless you share it. It contains team, user, schedule and integration names, so treat it as internal.

## Limitations

- It uses only the documented Opsgenie REST API. It can't see an integration's alert history, so "looks unused" is a heuristic. Verify in your account.
- What auto-syncs and what needs manual work comes from the Atlassian posts under [Sources](#sources). Atlassian may change the migration; check its current documentation.
- Chat, incoming call and outgoing integrations are recognised by integration type name, which is a heuristic.
- It can't see Opsgenie actions, SSO settings, Jira Cloud mobile app setup, or who calls your configuration APIs. Those appear as checklists, marked *verify in your account*.
- Field names and endpoint behaviour come from Opsgenie's public API docs. If Atlassian changes the API, some checks may come back as not checked. Verify anything surprising in your account.
- Schedule gaps come from the timeline endpoint, in UTC. Deliberate gaps, such as business-hours schedules, still show up; whether they're acceptable is your call.
- "Email only" and "Opsgenie app only" are judged from notification rule steps, falling back to contact methods.
- This tool reads the Users, Teams, Schedules and Notifications configuration APIs itself, so it stops working against Opsgenie once those retire in April 2027. Run it before then.
- Not audited: Jira/ITSM field mappings, custom user roles, and alert or incident history.
- Critical-path selection is a heuristic. You know your business-critical services better than any script does.

## Running the tests

```bash
python -m unittest -v
```

## After the audit

Fix anything critical first. Then prove each critical path end to end with a synthetic alert, in Opsgenie now and again in JSM Operations (or your new tool) before cutover.

- Free Opsgenie Readiness Check: <https://aspectiqops.com/readiness-check>
- If you want an independent second pair of eyes, AspectIQ offers a fixed-scope [Observability Cutover Check](https://aspectiqops.com/cutover-check).

## Sources

- Atlassian Community, *Office hours: Opsgenie migration to JSM Operations (Oct 28 Q&A)*: what auto-syncs and what needs manual work (chat integrations, actions and incident rules, phone numbers, SSO, Jira Cloud mobile app, SMS/voice sender IDs). <https://community.atlassian.com/forums/discussion/3317045/office-hours-opsgenie-migration-to-jsm-operations-oct-28-q-a>
- Atlassian Community, *Good news for the future of api.opsgenie.com and api.eu.opsgenie.com*: the alert API and `*.opsgenie.net` email integrations keep working; the configuration APIs retire in April 2027. <https://community.atlassian.com/forums/discussion/3313548/good-news-for-the-future-of-api-opsgenie-com-and-api-eu-opsgenie-com>
- Atlassian Community, *Heartbeat ping through integration API*: JSM heartbeat pings need an Atlassian account API token with `read:ops-config` and `write:ops-config`; GenieKey is not supported (JSDCLOUD-18241). <https://community.atlassian.com/forums/discussion/3283010/heartbeat-ping-through-integration-api>

## Author and license

Built by **Stephen Ternes**, founder of [AspectIQ](https://aspectiqops.com). He has 20+ years in enterprise monitoring and observability, including the VA Enterprise Command Center (100,000+ endpoints), AppDynamics architecture at Cisco, and hundreds of Nimsoft deployments, and now focuses on OpenTelemetry migrations and AI Operations. [LinkedIn](https://www.linkedin.com/in/stephenternes) · [YouTube](https://www.youtube.com/@StephenTernes)

MIT licensed; see [LICENSE](LICENSE). Issues and pull requests welcome.

Not affiliated with or endorsed by Atlassian. Opsgenie, Jira Service Management, incident.io and PagerDuty are trademarks of their respective owners.
