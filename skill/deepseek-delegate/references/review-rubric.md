# Reviewing a delegated change

## 1. Caller verdict (always)

After `run` succeeds, the calling agent (Claude, GPT or Gemini) reviews the diff and runs
the tests, then records:

```bash
python3 <skill>/scripts/delegate.py verdict <run_id> --met AC1,AC2 --unmet AC3 \
  --tests pass|fail|skipped --accepted yes|no --notes "one line"
```

`--met/--unmet` computes the match score (met / total). Use `--match 0.0-1.0` instead when
there are no criteria. Score only what the diff and the tests show:

| match | meaning |
|---|---|
| 1.0 | every criterion met, tests pass, nothing out of scope |
| 0.7-0.9 | criteria met with small fixes by the caller, or one minor gap |
| 0.4-0.6 | partly right; needed a feedback round or real rework |
| 0.0-0.3 | wrong approach, broke things, or ignored the spec |

Review checklist: every `NOTE(deepseek)` comment; each criterion against the diff;
edge cases the spec names; no unrelated edits; style matches; no new dependency, network
call, file deletion or secret; tests actually exercise the change.

## 2. LLM-as-judge (optional, for audits and drift checks)

```bash
python3 <skill>/scripts/delegate.py judge <run_id> --provider anthropic \
  [--tests-log test-output.txt]
```

The judge sees only the spec, criteria, diff and test output. It returns per-criterion
met/evidence and four 0-4 scores: `spec_compliance`, `correctness`, `scope_discipline`,
`style_consistency`. Overall = 0.5 x criteria-met ratio + 0.5 x rubric mean / 4.

Bias controls built in:
- **Self-preference**: models rate their own family's output higher. Prefer a judge from a
  different family than DeepSeek (`anthropic`, `openai`, `gemini`). `--provider deepseek`
  works but is flagged `self_preference_risk` in the trace.
- **Verbosity / confidence**: the prompt tells the judge not to reward length or comments.
- **Evidence**: every criterion needs one sentence of evidence pointing at the diff.
- **Determinism**: temperature 0, single JSON answer.

The judge does not replace running the tests. Use `stats` to watch the average gap between
judge scores and caller verdicts; a growing gap means one of the two reviewers is drifting.
