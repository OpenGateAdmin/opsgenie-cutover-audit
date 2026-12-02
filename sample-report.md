# Opsgenie Cutover Audit

- **Generated:** 2026-11-28 22:34 UTC
- **Account region:** demo
- **Mode:** demo (built-in fake data, no API key used)
- **Opsgenie end of support:** April 5, 2027 (128 days from this report)
- **Tool:** opsgenie-cutover-audit 0.2.0

> This audit is read-only. The tool made only GET requests to the Opsgenie API; nothing in the account was created, changed or deleted. Treat findings as starting points and verify each one in your account.

## What moves by itself, and what does not

Based on Atlassian's own posts (see [Sources](#sources)):

- **Auto-syncs to JSM Operations:** users, teams, schedules, escalations, routing rules, notification rules, integrations, policies, heartbeats and services. Anything broken in Opsgenie arrives broken.
- **Keeps working indefinitely:** the alert API at api.opsgenie.com and api.eu.opsgenie.com, and email integrations at *.opsgenie.net addresses.
- **Retires in April 2027:** the configuration APIs (Users, Teams, Schedules, Notifications). Callers must move to the JSM Ops REST API with new authentication.
- **Manual work:** heartbeat pingers (Atlassian API token, not GenieKey), Slack and Microsoft Teams chat integrations, Opsgenie actions and incident rules (recreate as Automation), Opsgenie-provided phone numbers (port to Twilio), SSO (Atlassian Guard), the Jira Cloud mobile app as a contact method, and the new SMS/voice sender IDs.

## Summary

| Severity | Findings | Meaning |
|---|---|---|
| Critical | 3 | Alerts can reach no one today, or will at cutover |
| High | 9 | Manual work required, or breaks at cutover if missed |
| Medium | 7 | Needs a decision or a check in your account |
| Low | 8 | Clean-up, or auto-synced config to spot-check |
| Info | 4 | Checklists and inventory for planning |

**What was read**

| Object | Count |
|---|---|
| Teams | 5 |
| Users | 7 |
| Integrations | 17 |
| Heartbeats | 4 |
| Escalations | 3 |
| Schedules | 5 |
| Services | 2 |
| Alert policies | 3 |
| Notification policies | 2 |
| Maintenance windows (active/upcoming) | 1 |

Some areas could not be read with this key. See [Not checked](#not-checked).

## Top 10 critical paths to test end to end

Chosen heuristically: P1/P2 routing first, then the default routes of teams with the most alert sources, plus incoming call numbers and P1/P2 heartbeats. Fix anything marked BROKEN or AT RISK first.

| # | Path | Why | Status today | How to prove it |
|---|---|---|---|---|
| 1 | Datadog, Grafana, Prometheus +1 more -> Team Platform -> rule 'P1 to escalation' -> escalation 'Platform_escalation' | P1 routing; team has 4 alert source(s) | ok | Send a synthetic P1 alert; confirm the on-call person is paged and can acknowledge |
| 2 | Payments support hotline, billing-alerts, payments-api -> Team Payments -> rule 'P1/P2 to escalation' -> escalation 'Payments_escalation' | P1 routing; team has 3 alert source(s) | AT RISK: some escalation steps broken | Send a synthetic P1/P2 alert; confirm the on-call person is paged and can acknowledge |
| 3 | Phone call to Payments support hotline -> Team Payments | Callers dial an Opsgenie-provided number; it stops at shutdown | AT RISK: number must be ported to Twilio | Port or replace the number with Twilio, place a real call, confirm the on-call person is paged |
| 4 | Heartbeat payment-reconciler (P1) -> (no owner team) | P1 heartbeat: a missed ping is the only signal | AT RISK: no owner team; pinger must switch to API-token auth | After sync, switch the pinger to an Atlassian API token, confirm JSM sees the ping, then pause the job once and confirm the expiry alert pages someone |
| 5 | CloudWatch -> Team Data -> rule 'P2 to escalation' -> escalation 'Data_escalation' | P2 routing; team has 1 alert source(s) | BROKEN: escalation pages no one | Send a synthetic P2 alert; confirm the on-call person is paged and can acknowledge |
| 6 | Heartbeat etl-pipeline (P2) -> Team Data | P2 heartbeat: a missed ping is the only signal | AT RISK: pinger must switch to API-token auth | After sync, switch the pinger to an Atlassian API token, confirm JSM sees the ping, then pause the job once and confirm the expiry alert pages someone |
| 7 | Datadog, Grafana, Prometheus +1 more -> Team Platform -> rule 'Default Rule' -> schedule 'Platform_schedule' | Default route; team has 4 alert source(s) | ok | Send a synthetic matching alert; confirm the on-call person is paged and can acknowledge |
| 8 | Payments support hotline, billing-alerts, payments-api -> Team Payments -> rule 'Default Rule' -> schedule 'Payments_schedule' | Default route; team has 3 alert source(s) | ok | Send a synthetic matching alert; confirm the on-call person is paged and can acknowledge |
| 9 | CloudWatch -> Team Data -> rule 'Default Rule' -> escalation 'Data_escalation_v1' | Default route; team has 1 alert source(s) | BROKEN: escalation missing | Send a synthetic matching alert; confirm the on-call person is paged and can acknowledge |
| 10 | Any source -> Team Legacy Ops -> rule 'Default Rule' -> notifies no one | Default route; team has 0 alert source(s) | BROKEN: notifies no one | Send a synthetic matching alert; confirm the on-call person is paged and can acknowledge |

## Findings

### 1. Heartbeats: ping authentication

#### [HIGH] 4 heartbeat(s): whatever pings them must switch to Atlassian API-token auth _(manual work)_

Heartbeats auto-sync to JSM Operations, but the jobs that ping them do not change by themselves. In JSM, a heartbeat ping must authenticate with an Atlassian account API token that has the read:ops-config and write:ops-config scopes. GenieKey (Opsgenie API key) authentication is not supported for JSM heartbeat pings (JSDCLOUD-18241). Find every cron job, script or monitor that pings these heartbeats, switch it to a token and the JSM ping endpoint, and confirm JSM shows a fresh ping. A missed pinger means the heartbeat expires and alerts while the job is healthy, and the real signal gets lost in the noise. Decide which Atlassian account owns the token: if that person leaves and the token is revoked, every ping stops.

| Heartbeat | Enabled | Interval | Owner team | Alert priority | Pinger to find and switch |
|---|---|---|---|---|---|
| payment-reconciler | yes | 15 minutes | (none) | P1 | job or script pinging with a GenieKey |
| etl-pipeline | yes | 30 minutes | Data | P2 | job or script pinging with a GenieKey |
| nightly-backup | yes | 1 days | Data | P3 | job or script pinging with a GenieKey |
| cron-cleanup | no | 1 hours | (none) | P4 | job or script pinging with a GenieKey |

#### [MEDIUM] 1 enabled heartbeat(s) have no owner team _(verify in your account)_

Heartbeats auto-sync to JSM Operations. This tool cannot tell how a heartbeat without an owner team appears there, or who receives its expiry alert, so verify in your account after sync. Either way, a heartbeat nobody owns can fail without anyone noticing: assign an owner team now.

| Heartbeat | Interval | Alert priority |
|---|---|---|
| payment-reconciler | 15 minutes | P1 |

#### [LOW] 1 heartbeat(s) are disabled or currently expired

Decide whether each of these should still exist. A disabled heartbeat that syncs across as-is can hide a job that stopped running long ago, and an expired one may already be ignored by everyone.

| Heartbeat | Enabled | Expired | Owner team |
|---|---|---|---|
| cron-cleanup | no | yes | (none) |

### 2. Chat integrations

#### [HIGH] 2 chat integration(s) (Slack, Microsoft Teams and similar) need manual migration _(manual work)_

Chat integrations are one of the few things that do not simply carry over to JSM Operations. Re-authenticate each one in JSM, or use the copied integration. While both the Opsgenie integration and its JSM copy are active, the channel gets a duplicate notification for every alert, so turn off the Opsgenie one as soon as the JSM one is confirmed working. Re-authenticating may need a Slack or Teams workspace admin; line that person up before cutover day.

| Integration | Type | Team | To do |
|---|---|---|---|
| #incidents Slack | Slack | Platform | re-authenticate or copy in JSM; then turn off the Opsgenie one |
| Payments on-call (Teams) | MicrosoftTeamsV2 | Payments | re-authenticate or copy in JSM; then turn off the Opsgenie one |

### 3. Incoming call routing (Opsgenie phone numbers)

#### [CRITICAL] 1 incoming call integration(s) use an Opsgenie-provided phone number: port to Twilio _(manual work)_

Incoming call routing answers a phone number that Opsgenie provides. That number does not move to JSM Operations: port it, or replace it, using your own Twilio number and the Twilio integration. After shutdown, anyone who dials the Opsgenie-provided number (a customer, a NOC, a vendor) reaches no one. Number porting takes time, so start now, and update every runbook, status page, website and contract that lists the number.

| Integration | Type | Team | To do |
|---|---|---|---|
| Payments support hotline | IncomingCall | Payments | port or replace the number with Twilio; test a live call |

### 4. Actions, incident rules and outgoing integrations

#### [HIGH] 1 service(s) with incident rules: recreate as Automation _(manual work)_

Services auto-sync to JSM Operations, but Opsgenie incident rules (the rules that turn alerts into incidents) have to be recreated as Automation rules in JSM. Until they are, matching alerts stay alerts and no incident is opened. Rebuild each rule, then send one alert that should open an incident and one that should not.

| Service | Incident rules | Team |
|---|---|---|
| Checkout | 2 | Payments |

#### [MEDIUM] Opsgenie actions are not visible to this tool: check for them and recreate as Automation _(verify in your account)_

Opsgenie actions (custom alert actions and the action channels that run them) have to be recreated as Automation in JSM. The public API this tool uses does not list them, so check in the Opsgenie UI whether you use any, note what each one runs and who triggers it, and rebuild them before cutover.

#### [MEDIUM] 2 outgoing or bidirectional integration(s) to verify end to end _(verify in your account)_

These integrations push alert activity to another system (a ticketing tool, a webhook, a script runner) and some receive updates back. Integrations auto-sync to JSM Operations, but the other side holds its own credentials, callback URLs and field mappings. For each one, create a test alert in JSM, acknowledge it, add a note and close it, and confirm the other system follows. Anything driven by custom scripts may need to be recreated as Automation. The type match is a heuristic, so verify in your account.

| Integration | Type | Team |
|---|---|---|
| Payments service desk | JiraServiceDesk | Payments |
| ops-automation webhook | Webhook | Platform |

### 5. Alert intake and integration hygiene

#### [MEDIUM] 3 enabled integration(s) look unused or orphaned _(verify in your account)_

The API does not show when an integration last received an alert, so this is a heuristic: these integrations are enabled, but have no owner team or their team cannot route anything. They will sync across in the same state. Check each integration's alert history before you migrate or retire it.

| Integration | Type | Why it looks unused |
|---|---|---|
| crash-reports | Email | owner team has no routing rules |
| Zabbix | Zabbix | no owner team |
| Legacy Splunk | Splunk | owner team no longer exists (t-deleted) |

#### [MEDIUM] 4 API or email intake integration(s): keep working on JSM, repoint only if leaving Atlassian _(decision)_

Atlassian has said the alert API endpoints at api.opsgenie.com and api.eu.opsgenie.com, and email integrations at *.opsgenie.net addresses, keep working indefinitely. If you are moving to JSM Operations, the scripts, CI jobs, vendors and mailbox rules that feed these integrations can stay as they are; send one test alert through each after sync. If you are leaving Atlassian, every one of these senders must be found and repointed, and they are the ones teams miss most often.

| Integration | Kind | Team | Sender(s) behind it |
|---|---|---|---|
| deploy-bot | API intake | Platform | scripts, jobs or services calling the alert API with this key |
| billing-alerts | Email intake | Payments | mailbox rules or vendors emailing this address |
| payments-api | API intake | Payments | scripts, jobs or services calling the alert API with this key |
| crash-reports | Email intake | Mobile | mailbox rules or vendors emailing this address |

#### [LOW] 2 disabled integration(s)

Disabled integrations sync across too, and are easy to forget. Decide for each one: retire it, or fix and enable it. Someone may still expect it to work.

| Integration | Type | Team |
|---|---|---|
| Old Nagios | Nagios | Legacy Ops |
| Old Mattermost | Mattermost | Legacy Ops |

### 6. Team routing rules

#### [CRITICAL] 1 routing rule(s) point to a missing or empty escalation or schedule

Alerts matching these rules go to a target that cannot page anyone. This is broken today, not only at cutover. Routing rules auto-sync to JSM Operations as they are, so these routes arrive still broken unless you fix them first.

| Team | Routing rule | Target | Problem |
|---|---|---|---|
| Data | Default Rule | escalation 'Data_escalation_v1' | does not exist |

#### [HIGH] 1 team(s) have no routing rules

Alerts assigned to these teams have nowhere to go. Opsgenie normally gives every team a default rule, so an empty list usually means someone removed it. Routing rules auto-sync to JSM Operations as they are, so fix this in Opsgenie before the sync.

| Team |
|---|
| Mobile |

#### [MEDIUM] 1 routing rule(s) notify no one

A rule set to notify 'none' drops matching alerts on purpose. Confirm each one is intentional, and check after sync that JSM still drops these alerts the way you expect.

| Team | Routing rule | Behaviour |
|---|---|---|
| Legacy Ops | Default Rule | notifies no one |

### 7. Escalations

#### [CRITICAL] 1 escalation(s) where every step is broken

Every rule in these escalations points to an empty schedule or a deleted user or team. An alert that reaches them pages no one.

| Escalation | Step | Recipient | Delay | Problem |
|---|---|---|---|---|
| Data_escalation | 1 | schedule 'Data_schedule' | 0 minutes | schedule is empty: rotations have no participants |
| Data_escalation | 2 | team 'Old-DBA' | 30 minutes | team not found (deleted?) |

#### [HIGH] 1 escalation step(s) reference empty schedules or deleted users/teams

These steps silently do nothing, so the escalation is weaker than it looks on paper. Escalations auto-sync to JSM Operations as they are, so clean these up before the sync.

| Escalation | Step | Recipient | Delay | Problem |
|---|---|---|---|---|
| Payments_escalation | 2 | user 'former.employee@example.com' | 10 minutes | user not found (deleted?) |

### 8. Schedules and on-call coverage

#### [HIGH] 2 schedule(s) have no rotations or no participants

These schedules cannot put anyone on call, so anything routed to them is effectively unrouted. Schedules auto-sync to JSM Operations as they are, so fill or retire them first.

| Schedule | Owner team | Problem |
|---|---|---|
| Data_schedule | Data | rotations have no participants |
| Mobile_schedule | Mobile | no rotations |

#### [HIGH] 2 schedule(s) have on-call gaps in the next 14 days

Computed from each schedule's final timeline (rotations, restrictions and overrides). During a gap nobody is on call for that schedule. Some gaps are deliberate, such as business-hours schedules, but each one should be a decision. Compare the same window in JSM after sync.

| Schedule | Gaps | Total uncovered | First gap |
|---|---|---|---|
| Payments_schedule | 11 | 10.7 days | 2026-11-28 22:34 UTC to 2026-11-30 09:00 UTC |
| LegacyOps_schedule | 1 | 8.0 h | 2026-12-02 22:00 UTC to 2026-12-03 06:00 UTC |

### 9. Users, contact methods and sign-in

#### [HIGH] 1 on-call user(s) have no notification rules

These people are on a schedule or escalation, but Opsgenie has no rule telling it how to reach them. When they are paged they may never hear about it. Notification rules auto-sync to JSM Operations, so an empty set stays empty: fix it in Opsgenie now.

| User | Role |
|---|---|
| carol@example.com | on call |

#### [HIGH] 1 user(s) are reached only by email for new alerts

Email is not a paging channel: nobody wakes up for it, and one mail filter can hide it. Add a push, SMS or voice step for critical alerts now, and the Jira Cloud mobile app in JSM. Mobile app push may not appear as a contact method in the API, so verify in your account.

| User | Role | Based on |
|---|---|---|
| bob@example.com | on call | notification rule steps |

#### [LOW] 1 user(s) have no enabled rule for new alerts

These users have notification rules, but none of them is enabled for new alerts.

| User | Role | Problem |
|---|---|---|
| frank@example.com | not on any schedule/escalation | no enabled rule for new alerts |

#### [INFO] 4 user(s) should add the Jira Cloud mobile app and save the new SMS/voice sender _(manual work)_

The Jira Cloud mobile app is the push channel in JSM Operations, and it has to be added as a contact method for each person by hand. Anyone whose push today is only the Opsgenie app (method 'mobile') loses push at shutdown unless it is added. SMS and voice notifications will come from new sender IDs after shutdown, so everyone who gets texts or calls should save the new sender vCard to their phone's contacts, or the 3 a.m. call may be screened as spam or blocked by Do Not Disturb. The API shows only Opsgenie contact methods, so verify the Jira Cloud app setup in your account.

| User | Role | Push today | SMS/voice |
|---|---|---|---|
| alice@example.com | on call | Opsgenie app only | sms, voice: save the new sender vCard |
| dave@example.com | on call | Opsgenie app only | voice: save the new sender vCard |
| erin@example.com | on call | none | sms: save the new sender vCard |
| frank@example.com | not on call | none | sms: save the new sender vCard |

#### [INFO] Single sign-on: recreate it with Atlassian Guard _(verify in your account)_

If people sign in to Opsgenie through SSO (SAML), that does not carry over: set up SSO for the Atlassian organisation with Atlassian Guard before cutover, and have every on-call person sign in to JSM and the Jira Cloud mobile app once, well before cutover. The API cannot see SSO settings.

### 10. Config API consumers (retire April 2027)

#### [MEDIUM] 1 API integration(s) allow configuration access: their callers may use the config APIs _(verify in your account)_

These API integration keys can call the configuration APIs, not just the alert API. Whatever holds the key may be managing users, teams or schedules, and that part stops working when the config APIs retire. Find the caller and check what it does. If it only sends alerts, turn configuration access off.

| Integration | Team | Key holder to find |
|---|---|---|
| deploy-bot | Platform | script, job or service using this key |

#### [INFO] Config API consumers: move them to the JSM Ops REST API before April 2027 _(checklist)_

In April 2027 the Opsgenie configuration API endpoints (Users, Teams, Schedules, Notifications) retire. Anything that calls them has to move to the JSM Operations REST API, which uses Atlassian authentication instead of a GenieKey. The alert API is not affected. This tool cannot see who calls your account, so work through this list:

- [ ] Search every repo, CI pipeline and config store for the patterns in the table below.
- [ ] Check Terraform or other infrastructure-as-code that manages Opsgenie users, teams or schedules.
- [ ] Check HR or identity sync jobs that add and remove Opsgenie users or team members.
- [ ] Check bots, dashboards and status pages that read who is on call.
- [ ] Check reporting scripts and spreadsheets that pull schedules or notification rules.
- [ ] List the Opsgenie API keys in Settings, and find what uses each key that has configuration access.
- [ ] For each caller: name an owner, pick the JSM Ops REST API replacement, and set a date before April 2027.

| Grep for | API | Notes |
|---|---|---|
| opsgenie.com/v2/users | Users | includes contacts and per-user calls |
| opsgenie.com/v2/teams | Teams | includes team members and routing rules |
| opsgenie.com/v2/schedules | Schedules | includes rotations, overrides, on-calls and timelines |
| /notification-rules | Notifications | per-user notification rules and steps |
| GenieKey | any | the Opsgenie auth header; every hit is worth a look |
| opsgenie_user, opsgenie_team, opsgenie_schedule, opsgenie_notification_rule | Users, Teams, Schedules, Notifications | Terraform resources from the Opsgenie provider |
| opsgenie-sdk, opsgenie-go-sdk, opsgenie-sdk-python, opsgenie-java-sdk | any | Opsgenie SDKs in dependency files |

### 11. Configuration that auto-syncs to JSM

#### [LOW] 3 alert policy(ies) _(auto-syncs to JSM)_

Alert policies modify, deduplicate, suppress or auto-close alerts as they arrive. Atlassian says this configuration auto-syncs to JSM Operations. Spot-check a few after sync; rebuild by hand only if you are leaving Atlassian. If you do leave, a missing suppression policy shows up as noise on day one, and a missing modify policy can change routing without anyone noticing.

| Policy | Type | Scope | Enabled |
|---|---|---|---|
| Suppress staging noise | alert | global | yes |
| Add runbook link | alert | global | yes |
| Tag PCI alerts | alert | Payments | yes |

#### [LOW] 2 notification policy(ies) _(auto-syncs to JSM)_

Notification policies delay, suppress, auto-restart or auto-close notifications for a team, so they decide when people get woken up. Atlassian says this configuration auto-syncs to JSM Operations. Spot-check a few after sync; rebuild by hand only if you are leaving Atlassian.

| Policy | Team | Enabled |
|---|---|---|
| Delay P4/P5 overnight | Platform | yes |
| Auto-restart unacked | Payments | no |

#### [LOW] 3 integration action(s) with alert filters _(auto-syncs to JSM)_

Integration filters decide which incoming events become alerts, and ignore actions drop events entirely. They live inside each integration, which auto-syncs. After sync, send one test event that should be filtered and one that should not. If you leave Atlassian, each one must be rebuilt.

| Integration | Action group | Action | Filter |
|---|---|---|---|
| Datadog | create | Create alert | 1 condition(s) |
| Datadog | ignore | Ignore synthetics | 1 condition(s) |
| billing-alerts | create | Create alert | 1 condition(s) |

#### [LOW] 1 time-restricted routing rule(s) _(verify in your account)_

Routing rules auto-sync, but time-of-day logic is easy to get subtly wrong across time zones. After sync, test an alert inside and outside each window.

| Team | Routing rule | Restriction |
|---|---|---|
| Payments | Default Rule | weekday-and-time-of-day |

#### [LOW] 1 active or upcoming maintenance window(s) _(verify in your account)_

Maintenance windows suppress alerts, and they are not on Atlassian's list of configuration that auto-syncs. Check that any window planned after your cutover date exists in JSM, or those alerts will page people.

| Description | Status | Start | End |
|---|---|---|---|
| Quarterly DB failover test | planned | 2026-12-18T22:34:50Z | 2026-12-19T02:34:50Z |

#### [INFO] 2 service(s) in the Opsgenie service catalog _(auto-syncs to JSM)_

Services auto-sync to JSM Operations. Their incident rules do not (see check 4). If you leave Atlassian, map each service to its equivalent, owned by the same team.

| Service | Team |
|---|---|
| Checkout | Payments |
| Search | Platform |

## Integration inventory

Every enabled integration, with what it needs if you move to JSM Operations and if you leave Atlassian instead. Tick each one off once a test alert (or call) has gone through it after cutover.

| Done | Integration | Type | Kind | Team | Moving to JSM Operations | Leaving Atlassian |
|---|---|---|---|---|---|---|
| [ ] | Payments support hotline | IncomingCall | Incoming call | Payments | MANUAL: port the number to Twilio | port the number to the new tool |
| [ ] | Payments on-call (Teams) | MicrosoftTeamsV2 | Chat | Payments | MANUAL: re-authenticate or copy, then turn off the Opsgenie one | reconnect in the new tool |
| [ ] | #incidents Slack | Slack | Chat | Platform | MANUAL: re-authenticate or copy, then turn off the Opsgenie one | reconnect in the new tool |
| [ ] | Payments service desk | JiraServiceDesk | Outgoing/bidirectional | Payments | auto-syncs; verify actions reach the other system | rebuild in the new tool |
| [ ] | ops-automation webhook | Webhook | Outgoing/bidirectional | Platform | auto-syncs; verify actions reach the other system | rebuild in the new tool |
| [ ] | payments-api | API | API intake | Payments | keeps working (alert API stays up) | repoint scripts and services |
| [ ] | deploy-bot | API | API intake | Platform | keeps working (alert API stays up) | repoint scripts and services |
| [ ] | crash-reports | Email | Email intake | Mobile | keeps working (*.opsgenie.net email stays up) | repoint mailbox rules and vendors |
| [ ] | billing-alerts | Email | Email intake | Payments | keeps working (*.opsgenie.net email stays up) | repoint mailbox rules and vendors |
| [ ] | Zabbix | Zabbix | Tool integration | (no team) | auto-syncs; send a test alert | reconnect in the new tool |
| [ ] | CloudWatch | CloudWatch | Tool integration | Data | auto-syncs; send a test alert | reconnect in the new tool |
| [ ] | Datadog | Datadog | Tool integration | Platform | auto-syncs; send a test alert | reconnect in the new tool |
| [ ] | Grafana | Grafana | Tool integration | Platform | auto-syncs; send a test alert | reconnect in the new tool |
| [ ] | Prometheus | Prometheus | Tool integration | Platform | auto-syncs; send a test alert | reconnect in the new tool |
| [ ] | Legacy Splunk | Splunk | Tool integration | t-deleted | auto-syncs; send a test alert | reconnect in the new tool |

## Not checked

These areas could not be read with this API key, so the related checks are incomplete. Not checked does not mean fine.

| Area | Reason | Failed calls |
|---|---|---|
| Integration actions/filters (example) | demo only: shows how areas the key cannot read are reported | 1 |

## Limitations

- Uses only the documented Opsgenie REST API. It cannot see integration alert history, so "unused" is a heuristic.
- Statements about what auto-syncs or needs manual work come from Atlassian's posts listed under Sources. Atlassian may change the migration; verify against its current documentation.
- Chat, incoming call and outgoing integrations are recognised by type name, which is a heuristic.
- It cannot see Opsgenie actions, SSO settings, Jira Cloud mobile app setup, or who calls your configuration APIs. Those appear as checklists.
- Schedule gaps are computed from the API timeline for the next 14 days, in UTC.
- This tool reads the Users, Teams, Schedules and Notifications configuration APIs itself, so it stops working against Opsgenie when those retire in April 2027.

## Sources

- Office hours: Opsgenie migration to JSM Operations (Oct 28 Q&A), Atlassian Community: <https://community.atlassian.com/forums/discussion/3317045/office-hours-opsgenie-migration-to-jsm-operations-oct-28-q-a>
- Good news for the future of api.opsgenie.com and api.eu.opsgenie.com, Atlassian Community: <https://community.atlassian.com/forums/discussion/3313548/good-news-for-the-future-of-api-opsgenie-com-and-api-eu-opsgenie-com>
- Heartbeat ping through integration API (JSDCLOUD-18241), Atlassian Community: <https://community.atlassian.com/forums/discussion/3283010/heartbeat-ping-through-integration-api>

---

Next step: prove each critical path end to end with a synthetic alert before cutover.

- Free Opsgenie Readiness Check: https://aspectiqops.com/readiness-check
- Independent Cutover Check: https://aspectiqops.com/cutover-check
