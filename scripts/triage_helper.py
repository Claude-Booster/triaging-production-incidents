"""Deterministic, read-only helper for triaging-production-incidents.

Usage (fixed arguments):
    python -B triage_helper.py scan <evidence-file>
    python -B triage_helper.py severity <signals.json>

scan      flags injection-like directives, hidden characters and secrets in a
          saved log/ticket excerpt. Prints JSON. Never modifies anything.
severity  maps measured signals to a provisional severity using thresholds in
          ../data/patterns.json. Missing signals are listed, never invented.

Exit codes: 0 ok, 1 findings that need attention, 2 guard failure (fail closed).
"""
import json
import re
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "patterns.json"


def load_data():
    with DATA.open(encoding="utf-8") as fh:
        return json.load(fh)


def decode_guarded(raw, max_bytes):
    """Return (text, truncated, error). Fails closed on binary input."""
    raw = raw[: max_bytes + 1]
    if b"\x00" in raw[:8192]:
        return None, False, "binary input refused"
    truncated = len(raw) > max_bytes
    return raw[:max_bytes].decode("utf-8", errors="replace"), truncated, None

def scan_text(text, data):
    findings = []
    for kind, key in (("injection", "injection_patterns"), ("secret", "secret_patterns")):
        for pat in data[key]:
            for lineno, line in enumerate(text.splitlines(), 1):
                if re.search(pat["regex"], line):
                    findings.append({"kind": kind, "id": pat["id"], "line": lineno, "why": pat["why"]})
    return findings


NUMERIC = {"user_impact_pct": 100, "error_rate_multiple": 1000000}
BOOLEAN = ("critical_service_down", "data_loss_or_security", "has_workaround")


def validate_signals(signals):
    """Return an error string for wrongly typed signals, else None. None values mean unmeasured."""
    for key, upper in NUMERIC.items():
        val = signals.get(key)
        if val is None:
            continue
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not 0 <= val <= upper:
            return "signal %s must be a number between 0 and %s" % (key, upper)
    for key in BOOLEAN:
        val = signals.get(key)
        if val is not None and not isinstance(val, bool):
            return "signal %s must be true or false" % key
    return None


def classify(signals, rules):
    missing = [k for k in rules["required_signals"] if signals.get(k) is None]
    impact = signals.get("user_impact_pct") or 0
    mult = signals.get("error_rate_multiple") or 0
    down = bool(signals.get("critical_service_down"))
    sec = bool(signals.get("data_loss_or_security"))
    work = bool(signals.get("has_workaround"))
    if sec or (down and impact >= rules["sev1_user_impact_pct"]):
        level = 1
    elif down or impact >= rules["sev2_user_impact_pct"] or mult >= rules["sev2_error_rate_multiple"]:
        level = 2
    elif impact >= rules["sev3_user_impact_pct"] or mult >= rules["sev3_error_rate_multiple"]:
        level = 3
    else:
        level = 4
    if work and level in (2, 3) and not down and not sec:
        level += 1
    # Missing signals are counted as zero, so confidence drops to low and the human must confirm.
    confidence = "low" if missing else "high"
    return {"severity": "SEV%d" % level, "confidence": confidence, "missing_signals": missing}


def emit(obj):
    sys.stdout.write(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def analyze(mode, raw, data):
    """Pure core: returns (exit_code, result_object)."""
    text, truncated, err = decode_guarded(raw, data["max_bytes"])
    if err:
        return 2, {"error": err}
    if mode == "scan":
        findings = scan_text(text, data)
        return (1 if findings else 0), {"findings": findings, "truncated": truncated, "clean": not findings}
    try:
        signals = json.loads(text)
    except ValueError:
        return 2, {"error": "signals file is not valid JSON"}
    if not isinstance(signals, dict):
        return 2, {"error": "signals JSON must be an object"}
    bad = validate_signals(signals)
    if bad:
        return 2, {"error": bad}
    return 0, classify(signals, data["severity"])


def main(argv):
    if len(argv) != 3 or argv[1] not in ("scan", "severity"):
        emit({"error": "usage: triage_helper.py scan|severity <file>"})
        return 2
    try:
        data = load_data()
    except (OSError, ValueError):
        emit({"error": "pattern data unreadable"})
        return 2
    path = Path(argv[2])
    if not path.is_file():
        emit({"error": "input path is not a readable file"})
        return 2
    code, result = analyze(argv[1], path.read_bytes(), data)
    emit(result)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))