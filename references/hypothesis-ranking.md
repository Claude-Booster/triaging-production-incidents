# Hypothesis ranking

Produce 2 to 4 ranked hypotheses. Each needs evidence, not intuition.

Score each hypothesis 0 to 3 on three axes, then rank by the sum:

| Axis | 0 | 3 |
|------|---|---|
| Temporal fit | onset unrelated to the change or event | onset within 15 minutes after it |
| Signal fit | no metric or log line supports it | at least two independent signals (a metric and a log pattern) support it |
| Precedent | no related ticket | a past incident with the same signature, resolved by a known fix |

Rules:
- Every score cites its source: a metric name and time range, a log query and count, or a ticket number. No citation means the score is 0.
- Always include a "change-related" hypothesis (recent deploy, config, flag, dependency) and an "unrelated or capacity" hypothesis, so the first guess is not anchored.
- A hypothesis is labelled Confirmed only when a disconfirming check was run and failed to rule it out. Otherwise label it Likely, Possible or Unverified.
- State for each hypothesis the one cheap read-only check that would raise or lower it.
- Never recommend the mutating fix as an action taken; list it under "Proposed actions (HUMAN APPROVAL REQUIRED)".
