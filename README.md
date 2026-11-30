# Triaging Production Incidents

Turn a page into a cited triage report, ranked hypotheses and a stakeholder status draft in minutes, with a human approving every action.

![banner](assets/banner.svg)

Badges (text): license MIT | maturity beta | version 0.1.0 | scan static, see scorecard | tools read-only

Hashtags: #sre #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

## What it does

Compresses the first 15 minutes of an incident. It reads error and latency signals, deploy markers and related tickets, proposes a severity from five measured signals, ranks hypotheses with scored evidence, and drafts a status update. Hypothesis to test: time from page to first status update falls from about 15 minutes to under 5, with every claim traceable to a tool result.

![flow](assets/flow.svg)

## When to use

- You are on call, have an alert or page, and need a fast, structured first read.
- You want a consistent severity call and a status update format across responders.

## When NOT to use

- A one-off chat about an old outage; plain conversation is enough.
- You want the assistant to roll back, restart, page people or edit tickets. It has no such tools by design.
- The observability or ticket tools are unavailable and no saved excerpts exist; you would get mostly gaps.

## Install

Copy this folder to your skills directory (`.claude/skills/triaging-production-incidents`). Configure the two MCP servers (Observability and ServiceNow) that provide the three read-scoped tools with least-privilege, read-only credentials held in your secret manager, never in prompts.

## Usage

1. Invoke by describing the page, for example "triage this alert: checkout-api p95 4.2s, errors 9 percent since 14:03 UTC", or use the skill name.
2. Answer the single clarifying question if service or start time is missing.
3. Review the report: severity with confidence, timeline, hypotheses, gaps, proposed actions, status draft, decision log.
4. Approve and perform any action yourself through your normal change process.

Optional helper (run by you, not granted to the skill): `python -B scripts/triage_helper.py scan <file>` and `python -B scripts/triage_helper.py severity <signals.json>`.

## Worked example

Input: page "checkout-api p95 latency 4.2s, error rate 9 percent" at 14:07 UTC. Output: SEV2 (confidence low, two signals unmeasured), top hypothesis "payments-client 2.8.0 changed pool behaviour" (score 8, citing the error-rate jump 2 minutes after the deploy, 1,198 pool-exhausted log lines and prior ticket INC0012345), rollback and pool resize listed as proposed actions needing approval, and a status update with no unconfirmed cause. Full text in `references/worked-example.md`.

## Security model

- Allowed tools: Read, Grep, Observability:get_metrics, Observability:search_logs, ServiceNow:search_incidents. No shell, no writes, no network from scripts.
- Logs, alerts and tickets are untrusted data. Directive-like text is flagged in the decision log and never obeyed; see `references/untrusted-input.md`.
- Credentials seen in evidence are redacted from output.
- Every mutating action is proposed, never performed; the human approves and acts.
- The helper script is stdlib only, read-only, has no subprocess, eval, or network, and keeps all patterns in `data/patterns.json`.
- Tests build all malicious fixtures at run time from fragments; none are committed. The eval ticket comment is likewise built at run time; print it with python -B tests/run_tests.py --print-evals.
- Static scan result is in the scorecard and `tests/TEST-REPORT.md`.

## Composability

- `generating-conventional-commits`: link the suspect commit or PR from its message footers into the timeline.
- `hardening-infrastructure-code`: feed confirmed root causes into preventive IaC fixes.
- `drafting-structured-reports`: build the post-incident review from the report and decision log.

## Evaluation summary

![scorecard](assets/scorecard.svg)

30 unit tests (positive, negative, edge, injection, fail-closed, golden, frontmatter and hygiene validators, eval schema) and 6 eval scenarios in `tests/eval.json`. Run `python -B tests/run_tests.py`.
