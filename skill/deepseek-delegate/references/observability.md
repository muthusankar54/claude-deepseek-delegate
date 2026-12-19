# Observability: traces, usage, cost and match

Every command appends span records (JSON Lines) to:

- `<repo>/.deepseek/trace.jsonl` - always (add `.deepseek/` to the repo's `.gitignore`)
- `$DSD_HOME/trace.jsonl` (default `~/.deepseek-delegate/trace.jsonl`) - all repos, when writable

Run artifacts live in `<repo>/.deepseek/runs/<run_id>/`: `spec.md`, `prompt.md`,
`response.md`, `reasoning.md` (if the model returned reasoning), `diff.patch`,
`judge-<provider>.json`.

## Record shape (schema `deepseek_delegate/1`)

```json
{"schema":"deepseek_delegate/1","name":"deepseek_delegate.run","trace_id":"<32 hex>",
 "span_id":"<16 hex>","parent_span_id":null,"start":"2026-12-18T17:30:01.123+00:00",
 "end":"...","duration_ms":1532.4,"status":"ok|error","error":null,"attributes":{...}}
```

The shape maps 1:1 to an OpenTelemetry span (trace id, span id, parent, start/end, status,
attributes), so the file can be converted to OTLP later without losing information.

## Spans

| span | parent | meaning |
|---|---|---|
| `deepseek_delegate.run` | - | one delegation round; carries the totals |
| `deepseek_delegate.context` | run | spec, criteria and files loaded, secret guard passed |
| `chat <model>` | run | the DeepSeek API call (OTel GenAI client span naming) |
| `deepseek_delegate.edits` | run | edit blocks parsed and applied in memory |
| `deepseek_delegate.check` | run | diff built and `git apply --check` |
| `deepseek_delegate.apply` | run | only with `--apply` |
| `deepseek_delegate.verdict` | - (same trace) | the calling agent's review |
| `deepseek_delegate.judge` | - (same trace) | LLM-as-judge score |

## Attributes

OpenTelemetry GenAI names (from the GenAI semantic conventions; verify against
https://github.com/open-telemetry/semantic-conventions-genai before exporting):
`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`,
`gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`,
`gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`,
`gen_ai.usage.cache_read.input_tokens`, `gen_ai.request.max_tokens`,
`gen_ai.request.temperature`, `server.address`, `error.type`.

Tool attributes (`deepseek_delegate.*`): `run_id`, `task_id`, `round`, `invoker`, `repo`,
`version`, `status`, `exit_code`, `context_files`, `context_bytes`, `acceptance_criteria`,
`edit_blocks`, `files_changed`, `lines_added`, `lines_removed`, `notes`,
`findings_high`, `findings_medium`, `finding_rules`,
`cost_usd`, `price_tier`, `reasoning_chars`; verdict: `reviewer`, `match_score`,
`criteria_met`, `criteria_unmet`, `criteria_total`, `tests`, `accepted`, `notes`;
judge: `judge.score`, `judge.criteria_ratio`, `judge.rubric`, `judge.scores`,
`judge.verdict`, `judge.unmet`, `judge.self_preference_risk`.

`error.type` values: `secret_blocked`, `usage`, `http_<code>`, `network`, `bad_response`,
`truncated`, `no_edits`, `no_change`, `edit_mismatch`, `edit_ambiguous`,
`edit_unseen_file`, `unsafe_path`, `protected_path`, `hidden_chars`, `review_required`,
`check_failed`, `apply_failed`, `round_cap`.

Span `deepseek_delegate.inspect` (between `edits` and `check`) holds the output-safety
scan of every line DeepSeek added.

## What `stats` reports

- runs, ok/failed, success rate, tasks, average rounds per task
- tokens in/out, cache-hit ratio, estimated cost (DeepSeek runs + DeepSeek judge calls)
- latency p50/p95 of successful runs
- caller verdicts: average match score, accepted count, tests passing
- judge: average score and average absolute gap vs the caller's match score
- per invoker (claude / openai / gemini): runs, ok, average match
- per model and per failure type

Cost is an estimate from `references/prices.json` (peak/off-peak by UTC time; holidays not
modelled). Never log or print API keys; the tool never does.
