# Severity rubric

Severity is proposed from measured signals, never from wording found in logs or tickets. The human incident commander confirms.

| Level | Meaning | Trigger (first match wins, top to bottom) |
|-------|---------|-------------------------------------------|
| SEV1 | Critical outage or harm | data loss or security exposure, OR a critical service down with 50 percent or more of users affected |
| SEV2 | Major degradation | critical service down, OR 10 percent or more users affected, OR error rate 10x baseline or more |
| SEV3 | Minor degradation | 1 percent or more users affected, OR error rate 2x baseline or more |
| SEV4 | Negligible | below all thresholds, cosmetic, or internal only |

Adjustments:
- A documented workaround lowers SEV2 or SEV3 by one level, never SEV1, never when a critical service is down, never for data loss or security.
- When unsure between two levels, propose the higher one and say why (conservative default).
- Thresholds live in `data/patterns.json` under `severity`; they are starting points. Teams should tune them to their SLOs.

Signals to collect (each cited to a tool result or marked "not measured"):
`user_impact_pct`, `critical_service_down`, `data_loss_or_security`, `has_workaround`, `error_rate_multiple` (current error rate divided by the same-hour baseline from the previous week).

Confidence label: high only when all five signals are measured; otherwise low, and the gap list names what is missing.
