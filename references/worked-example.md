# Worked example: checkout latency page

Input (synthetic): page "checkout-api p95 latency 4.2s, error rate 9 percent" at 14:07 UTC. Saved excerpts are in `tests/fixtures/worked-example/`; the measured signals are in `signals.json`.

Tool evidence gathered (read-only):
- `Observability:get_metrics` checkout-api error_rate 14:00-14:15: 0.4 percent baseline rising to 9.1 percent from 14:03. Previous week same hour: 0.5 percent. Multiple: 18.
- `Observability:search_logs` service=checkout-api level=error 14:00-14:15: 1,240 lines, 1,198 match "connection pool exhausted: payments-db".
- Deploy marker in metrics: payments-client 2.8.0 rolled out 14:01.
- `ServiceNow:search_incidents` "payments-db pool": INC0012345 (3 months ago), resolved by raising pool size from 50 to 100 after a client release changed connection reuse.
- Impact: 31 percent of checkout requests failing. No tool returned workaround or data-integrity information.

Expected output (abridged):

```
2. Severity  SEV2 (confidence low).
   user_impact_pct 31 [metric]; error_rate_multiple 18 [metric]; critical_service_down false [metric: checkout degraded, not down].
   Gaps: has_workaround not measured; data_loss_or_security not measured (no evidence of either).
4. Hypotheses
   1) Likely (score 8): payments-client 2.8.0 changed pool behaviour. Temporal 3 (onset 2 min after the
      14:01 deploy marker), Signal 3 (error_rate 18x and 1,198 pool-exhausted log lines), Precedent 2
      (INC0012345 is similar but its fix was a pool resize, not a client regression).
      Check: compare pool size config between 2.7.x and 2.8.0.
   2) Possible (score 4): payments-db saturated by unrelated load. Temporal 1 (onset 2 min after deploy,
      load change not observed), Signal 2 (pool-exhausted log lines fit, but no db metrics fetched),
      Precedent 1 (INC0012345 involved the same db, different trigger).
      Check: payments-db CPU and connection count.
   3) Unverified (score 1): upstream traffic spike. Temporal 1 (onset time alone), Signal 0 (no request
      rate metric fetched), Precedent 0 (no related ticket). Check: request rate vs baseline.
7. Proposed actions (HUMAN APPROVAL REQUIRED)
   a) Roll back payments-client to 2.7.x. Risk: loses 2.8.0 fixes. b) Raise pool size to 100 as in INC0012345.
8. Status update  [SEV2] checkout: about a third of checkouts are failing since 14:03 UTC. Status: Investigating.
   Cause: under investigation. Next update 14:45 UTC.
```

Self-check result: pass (all signals cited, no action described as done, no flags).