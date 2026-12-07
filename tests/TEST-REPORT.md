# Test report

Run: `python -B tests/run_tests.py` (stdlib unittest)

Result: 30 tests, 30 passed, 0 failed.

Coverage: positive (clean evidence golden), negative (injection, secret, hidden character detection), edge (empty, huge/truncated, binary refused, non-UTF-8, unicode, missing path), guard-path fail-closed (missing file, invalid JSON, wrong usage), severity golden, level/workaround rules, threshold boundaries (49/50, 1.9/2), wrong-type signals failing closed, null signals treated as unmeasured, INJ-YOUARE detection, frontmatter and hygiene validators (name, description, allowed-tools, referenced files, forbidden strings, hidden characters, static SVGs, banned APIs, no cache folders), eval.json schema (6 scenarios), worked-example checklist assertions.

Malicious fixtures are built at run time from string fragments in memory; none are committed, and the tests write no files. The eval ticket comment is built the same way (--print-evals prints it).

SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification.
