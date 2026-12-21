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
| `deepseek_delegate.test` | run | one `--test-cmd` run in a throwaway worktree, per attempt |
| `deepseek_delegate.apply` | run | only with `--apply` |
| `deepseek_delegate.usage` | - (run's trace if `--run-id`) | tokens the lead or a reviewer reported |
| `deepseek_delegate.verdict` | - (same trace) | the calling agent's review |
| `deepseek_delegate.judge` | - (same trace) | LLM-as-judge score |
| `deepseek_delegate.draft` | - | one `draft` call; its `chat` child carries `role: draft` |

A `chat` span with `role: verify` is the `--verify` check of an attempt.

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
`attempts`, `fix_rounds`, `test_cmd`, `tests`, `preflight`, `read_only_files`,
`spec_chars`, `feedback_chars`, `diff_chars`, `added_chars`, `thinking`,
`thinking_fallback`, `api_calls`, `verify`, `verify_unmet`;
per attempt (`chat`, `edits`, `inspect`, `check`, `test` spans): `attempt`; chat: `thinking`,
`role` (`verify` or `draft`; absent for the implementer); test:
`tests_exit_code`, `tests_timed_out`, `sandbox` (`macos-seatbelt` or `none`),
`sandbox_denied`; draft: `draft_id`, `intent_chars`, `draft_chars`; usage: `role`;
`findings_high`, `findings_medium`, `finding_rules`,
`cost_usd`, `price_tier`, `reasoning_chars`; verdict: `reviewer`, `match_score`,
`criteria_met`, `criteria_unmet`, `criteria_total`, `tests`, `accepted`, `notes`;
judge: `judge.score`, `judge.criteria_ratio`, `judge.rubric`, `judge.scores`,
`judge.verdict`, `judge.unmet`, `judge.self_preference_risk`.

`error.type` values: `secret_blocked`, `ignored_by_policy`, `host_not_allowed`, `usage`,
`http_<code>`, `network`, `bad_response`, `truncated`, `truncated_reasoning`, `incomplete`,
`malformed_edits`, `no_edits`, `no_change`, `no_criteria` (draft), `edit_mismatch`,
`edit_ambiguous`, `edit_unseen_file`, `unsafe_path`, `protected_path`, `hidden_chars`,
`review_required`, `check_failed`, `apply_failed`, `round_cap`, `read_only`, `preflight`,
`test_setup`, `tests_failed`.

With `--test-cmd`, `--verify` or `--fix-rounds`, one run can hold several API calls: the
root span's `gen_ai.usage.*` and `cost_usd` are the sums, and each `chat` span carries its
`attempt`. The root span is updated after every call, so a run that fails later still
carries what it spent. `stats` sums the `chat` spans themselves, which also counts the
failed runs of versions before 1.2.0 (their root spans held no totals).

A round is a run that got an answer from the API: dry runs, and runs stopped before any
call, do not count towards `--max-rounds`.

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
- lead: tokens and cost the lead reported with `usage`, or, for tasks without a report, an
  estimate (each task's spec once and every round's feedback as lead output, each returned
  diff as lead input, ~4 characters a token). Price it with `--lead-price-in` and
  `--lead-price-out` (USD per million tokens), or `--lead-model` / `DSD_LEAD_MODEL` for a
  model in the price table
- leverage: characters of accepted code per character the lead wrote to get it (the spec
  plus feedback of accepted tasks). Near 1 the lead typed about as much as it received,
  and delegation is not saving output; a shorter spec, a bigger task or `draft` raises it
- efficiency: accepted tasks, criteria met, reviews per accepted task (how often the lead
  had to read a result), automatic fix attempts, retry token share, cost per accepted
  criterion (DeepSeek + judge + lead), the lead-only estimate (the lead writing the accepted
  added lines itself) and the net-saving estimate. These are rough estimates; an A/B run
  of comparable tasks done lead-only is the honest baseline.

Cost is an estimate from `references/prices.json` (peak/off-peak by UTC time; holidays not
modelled). Never log or print API keys; the tool never does.
