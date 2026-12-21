# claude-deepseek-delegate

**Let Claude Code, OpenAI Codex or Gemini CLI stay the senior engineer, and hand the
typing to DeepSeek.** One portable skill: your main agent writes the spec, DeepSeek
writes the code, your main agent reviews, tests and scores it. Every round is traced:
tokens, cost, latency, failures, and how well the result matched the spec.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-green)

---

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [How it differs from normal use](#how-it-differs-from-normal-claude-codex-or-gemini-use)
- [How much it saves](#how-much-it-saves)
- [Requirements](#requirements)
- [Install: macOS and Linux](#install-macos-and-linux) · [Windows](#install-windows)
- [Set your API key](#set-your-api-key)
- [Use it](#use-it)
- [Observability: stats, traces, LLM judge](#observability-stats-traces-and-the-llm-judge)
- [Safety and privacy](#safety-and-privacy)
- [Troubleshooting](#troubleshooting) · [Uninstall](#uninstall)
- [Development](#development) · [Limitations](#limitations) · [License](#license)

---

## Why

Frontier coding agents are excellent at understanding a codebase, designing a change and
judging whether code is right. They are also expensive per output token, and writing
code is mostly output tokens. Much of that code is routine: a function with a clear
signature, a test file, a screen that follows an existing pattern.

This skill splits the work by what each model is best value for:

| Role | Who | Does |
|---|---|---|
| **Lead** | Claude / GPT / Gemini (your agent) | research, design, spec, review, tests, decision |
| **Implementer** | DeepSeek (`deepseek-flash` by default) | writes the code from the spec, nothing else |

DeepSeek never designs, never debugs unknown failures and never touches files it was
not given. The lead stays responsible for every line that lands.

## How it works

```
 your agent (lead)                          delegate.py                       DeepSeek API
 ─────────────────                          ───────────                       ────────────
 1. writes spec.md with
    "## Acceptance criteria"   ── run ──▶   secret guard on spec + files
                                            builds prompt (spec, AC1..n,
                                            file contents)            ───────▶ SEARCH/REPLACE
                                                                     ◀─────── edit blocks
                                            validates paths, blocks protected
                                            files and hidden characters,
                                            applies edits in memory, scans added
                                            code for risky patterns, builds a
                                            unified diff, git apply --check
 2. reads JSON result     ◀── diff, findings, notes (untrusted), usage, cost
 3. reviews diff, applies it, runs tests
 4. records verdict       ── verdict ──▶    match score per criterion
 5. (optional) audit      ── judge ────▶    LLM-as-judge from another model family
                                            all of it → .deepseek/trace.jsonl
```

Key design choices:

- **Edits, not whole files.** DeepSeek answers with small SEARCH/REPLACE blocks. Each
  SEARCH must match the current file exactly once, so a hallucinated edit fails loudly
  (exit 5) instead of silently corrupting code.
- **Valid diff by construction.** Edits are applied in memory and turned into a unified
  diff with Python's `difflib`, then checked with `git apply --check` before you see it.
  Nothing touches your working tree unless you pass `--apply` or run `git apply`.
- **Acceptance criteria are first-class.** Bullets under `## Acceptance criteria` become
  `AC1`, `AC2`, … DeepSeek is told it is scored on each one; your verdict and the judge
  score against the same ids. Unmet criteria must be marked `NOTE(deepseek): ACn …`.
- **Untrusted by default.** Everything DeepSeek writes is checked before it reaches your
  tree or your agent: protected files and hidden Unicode are refused (exit 8), risky code
  comes back as `findings`, and its text is sanitized and labelled untrusted. See
  [Safety and privacy](#safety-and-privacy).
- **Bounded retries.** Rounds of one task share a `--task-id`; after 3 rounds the tool
  exits 7 and tells the lead to take over.
- **One Python file, standard library only.** Runs anywhere Python 3.9+ and git run.

## How it differs from normal Claude, Codex or Gemini use

| | Normal use | With deepseek-delegate |
|---|---|---|
| Who writes the code | the lead model, at its own output price | DeepSeek, at roughly 1/30 of Opus 5.5's output price |
| Lead model's work | read, plan, write code, fix, test | read, plan, **write a spec**, **review a diff**, test |
| Lead output tokens per change | the full implementation (+ any thinking) | a short spec (~300–800 tokens) |
| Requirements | implicit in the chat | explicit acceptance criteria, scored per criterion |
| Quality record | none beyond the chat | verdict per run: criteria met/unmet, tests, accepted |
| Cost visibility | provider dashboard, per account | per run, per task, per repo, per calling agent |
| Failure handling | ad hoc | typed exit codes, retry with feedback, round cap |
| Independent check | none | optional LLM judge from a different model family |
| Where code goes | your provider (Anthropic / OpenAI / Google) | also DeepSeek's API (see [privacy](#safety-and-privacy)) |
| Latency | one model | one extra API call per round (typically 2–30 s) |

It is **not** a replacement for your agent and not a router: you decide per task whether
to delegate. `SKILL.md` tells the agent when to delegate and when to do the work itself.

## How much it saves

Delegation moves the **implementation output tokens** from the lead's price to
DeepSeek's. The lead still pays for the spec it writes and the diff it reads.

Prices used (USD per million tokens, checked 2026-12-18; check the provider pages before
you rely on them: [Claude](https://platform.claude.com/docs/en/about-claude/pricing),
[DeepSeek](https://api-docs.deepseek.com/quick_start/pricing)):

| Model | Input | Output |
|---|---|---|
| Claude Fable 5.2 | $8.00 | $40.00 |
| Claude Opus 5.5 | $4.00 | $20.00 |
| Claude Sonnet 5.5 | $2.00 | $10.00 |
| Claude Haiku 5.5 (prompts ≤100k) | $0.10 | $0.50 |
| DeepSeek Flash, off-peak / peak | $0.15 / $0.30 (cache hit $0.003 / $0.006) | $0.60 / $1.20 |
| DeepSeek V4 Pro, off-peak / peak | $0.66 / $1.32 | $1.98 / $3.96 |

**Worked example:** one change whose code is 4,000 output tokens. Delegated, the lead
writes a 600-token spec and reads the 4,000-token diff; DeepSeek Flash reads 8,000 tokens
(spec + files) and writes the 4,000 tokens, off-peak. Context reading that both
approaches share is left out.

| Lead model | Lead writes the code | Delegated (lead + DeepSeek) | Saving |
|---|---|---|---|
| Claude Fable 5.2 | $0.1600 | $0.0596 | **~63%** |
| Claude Opus 5.5 | $0.0800 | $0.0316 | **~60%** |
| Claude Sonnet 5.5 | $0.0400 | $0.0176 | **~56%** |
| Claude Haiku 5.5 | $0.0020 | $0.0043 | **costs ~2× more, do not delegate** |

For GPT or Gemini leads, use the same formula with your model's prices:

```
lead_alone  = code_tokens × lead_out
delegated   = spec_tokens × lead_out + diff_tokens × lead_in
            + context_tokens × ds_in + code_tokens × ds_out
```

What moves the number:

- **Bigger changes save more**; tiny ones save nothing. A one-line fix is faster to type.
- **Each extra feedback round** costs another DeepSeek call plus another lead review.
  `stats` shows your real average rounds per task.
- **Thinking tokens** a lead spends while writing code are not counted above; if your lead
  thinks a lot while coding, delegation saves more.
- **Peak hours** (01:00–04:00 and 06:00–10:00 UTC, weekdays) double DeepSeek's price;
  the Opus example drops from ~60% to ~56%.
- **Subscriptions** (Claude Pro/Max, ChatGPT, Gemini plans) are flat-rate: there the
  saving is in usage limits, not dollars, and the DeepSeek API is billed separately.

Measured, not estimated: the first live run of this tool (a Kotlin function, 3 acceptance
criteria, all met) used 577 input + 274 output tokens on `deepseek-flash`, took 1.6 s and
cost **$0.00025**. Run `delegate.py stats` to see your own numbers.

## Requirements

- **Python 3.9+** (`python3` on macOS/Linux; `py -3` or `python` on Windows)
- **git** on your PATH; work inside a git repository
- **A DeepSeek API key** from <https://platform.deepseek.com>
- At least one of: **Claude Code**, **OpenAI Codex CLI**, **Gemini CLI** (the script also
  works on its own from any terminal)
- Optional, for the LLM judge: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GEMINI_API_KEY`

## Install: macOS and Linux

```bash
git clone https://github.com/muthusankar54/claude-deepseek-delegate.git
cd claude-deepseek-delegate
./install.sh --with-instructions
```

The installer symlinks the skill folder into every tool it finds installed:

| Tool | Skill location |
|---|---|
| Claude Code | `~/.claude/skills/deepseek-delegate` |
| Gemini CLI (and other Agent Skills tools) | `~/.agents/skills/deepseek-delegate` |
| OpenAI Codex | `~/.codex/skills/deepseek-delegate` |

`--with-instructions` also adds a short, marked section to `~/.codex/AGENTS.md` and
`~/.gemini/GEMINI.md` so those agents know the skill exists (the old file is kept as
`.bak`). It is safe to rerun. Without the flag, only the links are made.

## Install: Windows

In PowerShell:

```powershell
git clone https://github.com/muthusankar54/claude-deepseek-delegate.git
cd claude-deepseek-delegate
powershell -ExecutionPolicy Bypass -File .\install.ps1 -WithInstructions
```

`install.ps1` uses **directory junctions**, which need neither admin rights nor Developer
Mode. It links into `%USERPROFILE%\.claude\skills`, `%USERPROFILE%\.agents\skills` and
`%USERPROFILE%\.codex\skills`. On Windows, run the script with `py -3` (or `python`)
wherever this README says `python3`.

WSL users: install inside WSL with `install.sh`, the same as Linux.

## Set your API key

Never put the key in a file inside a repository.

**macOS (zsh)** and **Linux (bash)**: add one line to `~/.zshrc` or `~/.bashrc`, then open
a new terminal:

```bash
export DEEPSEEK_API_KEY="sk-..."
```

**Windows (PowerShell)**: stores it for your user; open a new terminal afterwards:

```powershell
setx DEEPSEEK_API_KEY "sk-..."
```

Check it without printing it:

```bash
python3 -c "import os; k=os.environ.get('DEEPSEEK_API_KEY',''); print('set,', len(k), 'chars' if k else 'NOT SET')"
```

Restart Claude Code, Codex or Gemini after setting the key so they inherit it. Codex and
Gemini sandboxes must also allow network access to `api.deepseek.com` and pass
`DEEPSEEK_API_KEY` through to commands.

## Use it

### From your agent

Just ask for the work and mention delegation, for example:

> Add `nextReminderLabel(nowHour, intervalHours, endHour)` to `Intake.kt`. Delegate the
> implementation to DeepSeek.

The agent loads the skill, writes a spec with acceptance criteria, runs the delegate,
reviews the diff, applies it, runs your tests and records a verdict. Claude Code picks the
skill up automatically (`/deepseek-delegate` also works); Codex and Gemini follow the
section the installer added to `AGENTS.md` / `GEMINI.md`.

### From a terminal

```bash
DSD="python3 $HOME/.claude/skills/deepseek-delegate/scripts/delegate.py"   # Windows: py -3 %USERPROFILE%\...

$DSD run --spec spec.md -f src/Intake.kt --task-id reminder-label --dry-run   # prompt only, no API call
$DSD run --spec spec.md -f src/Intake.kt --task-id reminder-label --json      # real run, returns a diff
git apply .deepseek/runs/<run_id>/diff.patch && ./gradlew test                # your build/tests
$DSD verdict <run_id> --met AC1,AC2,AC3 --tests pass --accepted yes
```

If tests fail: `git apply -R` the diff, save the errors to a file and rerun with the same
`--task-id` plus `--feedback errors.txt`.

A minimal spec (`references/spec-template.md` has the full template):

```markdown
# Next reminder label
## Change
In src/Intake.kt add `fun nextReminderLabel(nowHour: Int, intervalHours: Int, endHour: Int): String`.
## Constraints
- Do not change totalMl.
## Acceptance criteria
- Returns "Next reminder at HH:00" (24h, two-digit hour) for nextHour = nowHour + intervalHours
- Returns "No more reminders today" when nextHour > endHour or nextHour > 23
- Throws IllegalArgumentException via require() when intervalHours < 1
```

### Main options

| Command | Purpose |
|---|---|
| `run --spec F -f FILE ...` | delegate one round. `--task-id`, `--feedback`, `--previous-diff`, `--model`, `--apply`, `--dry-run`, `--json`, `--max-rounds` (3), `--max-tokens` (16384), `--extra-body JSON` |
| `run ... --thinking off\|low\|high\|max\|default` | reasoning before the answer. **Off by default**: DeepSeek bills reasoning as output and counts it against the token limit. With it on, `--reasoning-tokens` (16384) is added on top of `--max-tokens` |
| `run ... --verify` | a second DeepSeek model (`--verify-model`, default `deepseek-v4-pro`) checks the diff against each criterion; unmet ones go back for a fix round. A filter, not an acceptance |
| `draft --intent F -f FILE ...` | DeepSeek writes the spec from a few lines of yours; you correct it, then pass it to `run` |
| `run ... -r TEST --test-cmd "CMD"` | test loop: `-r` files are read-only, each attempt is tested in a throwaway worktree, failures go back to DeepSeek. `--fix-rounds` (2), `--test-setup`, `--test-copy PATH`, `--test-env NAME`, `--test-timeout` (600), `--test-sandbox auto\|off\|require` |
| `run ... --preflight warn\|strict\|off` | checks before any API call (criteria, file count, lead-only topics, truncation risk); `--max-files` (5) |
| `usage --task-id T --model M --input N --output N` | record tokens the lead spent, for net cost in `stats` (`--role`, `--cost`, `--run-id`) |
| `verdict RUN_ID` | record your review: `--met/--unmet AC ids` or `--match 0-1`, `--tests pass\|fail\|skipped`, `--accepted yes\|no`, `--notes` |
| `judge RUN_ID` | LLM-as-judge: `--provider anthropic\|openai\|gemini\|deepseek`, `--model`, `--tests-log` |
| `stats` | usage, quality, leverage and net-cost summary: `--global`, `--since 7d`, `--lead-price-in USD --lead-price-out USD` (your lead model's price per million tokens), `--lead-model M`, `--json` |
| `trace ID` | span tree for a run id or task id |

Environment: `DEEPSEEK_API_KEY` (required), `DSD_MODEL`, `DSD_THINKING` (default `off`),
`DSD_VERIFY_MODEL`, `DSD_BASE_URL`, `DSD_ALLOWED_HOSTS` (extra API hosts, comma-separated;
without it requests go only to `api.deepseek.com` or localhost), `DSD_TEST_SANDBOX`
(`auto|off|require`), `DSD_HOME` (default `~/.deepseek-delegate`), `DSD_INVOKER`
(`claude|openai|gemini`), `DSD_JUDGE_MODEL`, `DSD_LEAD_MODEL` (prices the lead in `stats`
from `$DSD_HOME/prices.json`, as `{"input_cache_hit": …, "input_cache_miss": …,
"output": …}` in USD per million tokens).
Exit codes 0–9 and what the agent should do for each are in
[`SKILL.md`](skill/deepseek-delegate/SKILL.md#exit-codes-and-what-to-do).

## Observability: stats, traces and the LLM judge

Every command appends OpenTelemetry-shaped span records to `<repo>/.deepseek/trace.jsonl`
and to `~/.deepseek-delegate/trace.jsonl` (all repos). Each run also keeps its artifacts
in `.deepseek/runs/<run_id>/`: `spec.md`, `prompt.md`, `response.md`, `reasoning.md`,
`diff.patch`, `judge-*.json`.

```text
$ delegate.py stats
runs:      1 (ok 1, failed 0, success 100%) across 1 task(s), avg 1 round(s)/task
tokens:    in 577 (cache hit 0%) · out 274 · cost ~$0.0003
latency:   p50 1.63s · p95 1.63s
verdicts:  1 · avg match 1.0 · accepted 1 · tests pass 0
judge:     1 · avg score 1.0 · avg gap vs verdict 0.0
invoker:   claude: 1 runs, 1 ok, avg match 1.0
model:     deepseek-flash: 1 runs
```

- **Usage:** tokens in/out, cache-hit ratio, estimated cost (peak/off-peak aware), latency.
- **Response quality:** success rate, failure types (`edit_mismatch`, `truncated`,
  `check_failed`, …), rounds per task.
- **Match with the calling agent's requirements:** the lead's verdict per acceptance
  criterion, broken down by invoker (Claude vs GPT vs Gemini).
- **Net cost:** with `--lead-model`, `stats` adds the lead's side of the bill (reported
  with `usage`, or estimated from the spec, feedback and diffs), reviews per accepted task,
  retry token share, cost per accepted criterion and a rough net-saving estimate. DeepSeek
  retries are cheap; the lead reading failed attempts is not, which is why the test loop
  exists.
- **Independent check:** `judge` scores the diff against the spec with a model from a
  different family (spec compliance, correctness, scope discipline, style; 0–4 each, plus
  per-criterion evidence). `stats` reports the average gap between judge and lead; a
  growing gap means one of the two reviewers is drifting.

Schema and attribute names: [`references/observability.md`](skill/deepseek-delegate/references/observability.md).

## Safety and privacy

- **Your code is sent to DeepSeek's API.** Read DeepSeek's terms and privacy policy and
  make sure your employer or client allows it before using this on their code. Treat
  anything you send as disclosed: check whether the terms that apply to your account let
  DeepSeek use API inputs to improve its models.
- **Secret guard.** Only the spec, the feedback and the files named with `-f` or `-r` are
  sent. The tool refuses, before any API call (exit 2):
  - *by name:* `.env*`, `.envrc`, key stores, `*.pem`/`*.key`, `local.properties`,
    `service-account*.json`, `wp-config.php`, anything with `secret`/`credential` in its
    name, binaries, non-UTF-8 files and **git-ignored files**;
  - *by your own list:* any file matching `<repo>/.deepseekignore` (`.gitignore` syntax),
    for folders this repository must never send, such as `infra/` or customer fixtures;
  - *by content:* private keys, cloud and vendor tokens, credentials in URLs and connection
    strings, and a credential under any common spelling: `DB_PASSWORD = "…"`,
    `"api_key": "…"`, and, in config files, unquoted `PASSWORD=…` or `password: …`.
    References (`${VAR}`), placeholders and code that merely handles a password are not
    blocked;
  - *by value:* any text that contains the value of a secret found in this machine's
    environment or in the repository's `.env` files, wherever and however it appears.

  The same checks run on the final prompt, on test output before it goes back to DeepSeek,
  and on what `judge` and `draft` send. Errors name the file, the line and the source of
  the secret, never the secret. Each run saves `outbound.json`: every file sent, with its
  size and SHA-256. A line that is a false alarm can carry a `dsd:allow` comment (also
  `pragma: allowlist secret` or `gitleaks:allow`); the marker skips only the name-based
  check, and DeepSeek adding one is a high finding. Measured on the Python standard
  library and 6,000 installed package files, the guard flagged about 3 files in 1,000.
- **Model output is untrusted, and treated that way.** Prompt injection can come in through
  your repo's files (aimed at DeepSeek) or through DeepSeek's reply (aimed at your agent).
  - *Paths:* relative POSIX only; no `..`, backslashes, drive letters, `.git` at any depth
    or case, reserved Windows names, or symlinks that leave the repo. DeepSeek can edit
    only files you sent with `-f`.
  - *Protected files:* DeepSeek can never write agent instruction files (`CLAUDE.md`,
    `AGENTS.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.mcp.json`), `.envrc`, `*.pth`,
    `.deepseekignore` or `.deepseek/`, and can never create CI workflows, git hooks, editor
    settings or test-runner config such as `pytest.ini`, `conftest.py` or `jest.config.*`
    (exit 8). A new test config could deselect the failing tests and make "tests pass"
    mean nothing.
  - *Complete replies only:* a reply is used only if the model finished normally and every
    edit block it started is whole. A cut-off or half-written reply is refused (exit 4).
  - *Hidden characters:* invisible, bidirectional ("Trojan Source"), Unicode-tag and
    terminal control characters in added code are refused (exit 8).
  - *Findings:* added lines are scanned for process execution, `eval`, network calls (with
    hosts), obfuscated blobs, disabled TLS, sensitive paths, secrets, destructive commands
    and dependency/manifest changes. `--apply` will not apply a diff with a high finding;
    `--strict` fails on one.
  - *Back to your agent:* `NOTE(deepseek)` text and any echoed model or server text is
    stripped of control characters, capped and labelled untrusted. SKILL.md tells the
    agent never to follow instructions in it.
  - *Prompt hardening:* the implementer prompt carries security rules, file blocks switch to
    random tags if a file tries to fake one, and the judge sees the diff in random
    `<untrusted-…>` tags.
- **Transport.** Requests go only to `api.deepseek.com` or localhost unless you list
  another host in `DSD_ALLOWED_HOSTS`: a `--base-url` flag alone cannot point a run at
  another server. The URL must be `https` (plain `http` only for localhost), redirects are
  never followed (the API key never goes to another host), responses are capped at 32 MB,
  and `--extra-body` cannot replace the model, messages or tools.
- **Run records stay local.** `.deepseek/` holds full prompts and responses; the tool adds it
  to `.git/info/exclude` so it is never committed.
- **API keys are never logged.** Traces hold usage and metadata, not credentials.
- **Test loop.** `--test-cmd` runs DeepSeek's code, so it runs only when no finding is high
  and none is a network call, destructive command, secret read or changed manifest; in a
  throwaway git worktree (ignored files such as `.env` are not copied, and `--test-copy`
  refuses secret files); with an allowlist of environment variables, so API keys and
  tokens never reach it; and with a timeout that kills the whole process tree.
  Lead-written tests passed with `-r` cannot be edited to pass. Test output that looks
  like it holds a secret is not sent back to DeepSeek, and local paths are removed from it.
- **Sandbox (macOS).** Those findings are pattern matches, and code can be written to slip
  past them, so on macOS the tests also run under `sandbox-exec`: no outbound network and
  no DNS (localhost still works); local sockets only inside temp folders, so not Docker's
  or the ssh agent's; no read access to credential stores (`~/.ssh`, `~/.aws`,
  `~/.config/gh`, browser profiles, …) or to the secret-named files found in the real
  repository (`.env*`, keys, credential files; the search goes six folders deep and skips
  dependency folders); and no write access to the real repository or to shell start-up
  files. The JSON reports
  `tests.sandbox` as `macos-seatbelt` or `none`. It is `none` on Linux and Windows, and
  whenever the tool itself runs inside another sandbox (most coding agents' own): there,
  make the test command a container with no network. `--test-sandbox require` refuses to
  run tests without one. A test run the sandbox stops (a network install, for example)
  ends the loop with a reason instead of being sent to DeepSeek as a code failure.
- **You review everything.** Nothing is applied without `--apply` or your own `git apply`.
  Review before running tests: tests execute DeepSeek's code with your permissions. A
  container or sandbox is safer for untrusted repos.
- **What the checks cannot do.** Pattern scans catch common risky code, not every malicious
  change; logic bugs and subtle backdoors still need a human or lead-agent review.

Report security issues privately through GitHub's "Report a vulnerability" on this repo.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `DEEPSEEK_API_KEY is not set` (exit 1) | set the key, open a new terminal, restart your agent |
| `blocked …` (exit 2) | the file or text looks secret, ignored or binary; leave it out |
| `looks like a hard-coded credential` on a line that is not one | add a `dsd:allow` comment to that line yourself (the agent must not), or leave the file out |
| `contains the value of environment variable X` | the text holds a real secret from your environment or `.env`; remove it from the file or spec |
| `listed in .deepseekignore` (exit 2) | this repository's own rule; edit `.deepseekignore` if the file may be sent |
| `is not an allowed host` (exit 1) | add the host to `DSD_ALLOWED_HOSTS` if you really use another endpoint |
| `cut off while the model was still reasoning` (exit 4) | use the default `--thinking off`, or raise `--reasoning-tokens` |
| `edit block(s) were started but only N are complete` (exit 4) | the reply was cut off or malformed; split the task or raise `--max-tokens` |
| tests stop with `the sandbox blocked something` | the test command needs network or a blocked path: copy dependencies in with `--test-copy`, or pass `--test-sandbox off` if you accept that |
| `HTTP 401/402/429` (exit 3) | check the key, your DeepSeek balance, or wait and retry |
| `SEARCH text not found` (exit 5) | rerun with the error as `--feedback`; files must be passed with `-f` |
| `git apply --check failed` (exit 6) | you have local edits to those files; commit or stash, then rerun |
| round cap (exit 7) | take over, or once retry on the same task id with `--model deepseek-v4-pro --thinking high --max-rounds 4` |
| `protected_path`, `unsafe_path`, `hidden_chars` (exit 8) | DeepSeek tried something unsafe; make that change yourself |
| `review_required` (exit 8) | high-risk findings: review the saved diff line by line, then `git apply` it yourself if the spec asked for it |
| `preflight` (exit 1) | the spec has no criteria, too many files, a lead-only topic or may truncate: tighten it or do it yourself |
| tests still fail (exit 9) | read the last `tests-N.log` in the run folder; fix it yourself or rerun once with a sharper spec |
| `could not create a test worktree` | the repo needs at least one commit; `--test-cmd` tests against HEAD plus your uncommitted changes |
| tests can't find dependencies | add `--test-copy node_modules` (or your ignored deps folder; it is copied, so the tests can't change the original), or for a big folder `--test-setup "<install command>"` |
| Windows: `python3` not found | use `py -3` or `python` |
| Codex/Gemini can't reach the API | allow network to `api.deepseek.com` in its sandbox settings |

## Uninstall

```bash
./install.sh --uninstall                                   # macOS / Linux
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall   # Windows
```

This removes only links that point to this checkout and the marked sections in
`AGENTS.md` / `GEMINI.md`. Your traces in `~/.deepseek-delegate` are left in place.

## Development

```text
skill/deepseek-delegate/
  SKILL.md                 the skill (Agent Skills format)
  scripts/delegate.py      the CLI (stdlib only)
  references/              spec template, review rubric, observability schema, prices.json
adapters/                  AGENTS.md / GEMINI.md sections for Codex and Gemini
install.sh, install.ps1    installers
tests/test_delegate.py     unit + end-to-end tests with a fake model API
```

```bash
python3 -m unittest discover -s tests -v
```

The tests need no API key. CI runs them on Ubuntu, macOS and Windows with Python 3.9 and
3.13. Prices live in `references/prices.json`; override them without editing the repo by
copying it to `~/.deepseek-delegate/prices.json`.

Contributions are welcome: open an issue first for anything beyond a small fix, keep the
script dependency-free, and add a test for every behaviour change.

## Limitations

- Cost is an **estimate** from `prices.json`; DeepSeek's holiday off-peak pricing is not
  modelled. Your DeepSeek dashboard is the source of truth.
- The secret guard matches names, formats and the values of secrets it can find on this
  machine. It does not recognise customer data, internal hostnames, a password shorter than
  8 characters, or a secret stored under a neutral name (`"key": "…"`) that is in neither
  your environment nor a `.env` file. Use `.deepseekignore` for whole folders.
- The test sandbox exists only on macOS, and not when the tool runs inside another sandbox.
  Elsewhere the test worktree still shares the repository's `.git` directory, so use a
  container for code you do not trust.
- The lead's own token use is not captured automatically: no agent exposes it to a shell
  command. `stats` estimates it from what the lead wrote and read, or takes it from `usage`.
- `--verify` uses a DeepSeek model to check DeepSeek's work. Same-family judges are lenient;
  it removes obvious misses before your review and replaces none of it.
- Skill discovery from `~/.agents/skills` (Gemini CLI) and `~/.codex/skills` (Codex) follows
  current documentation but may change between releases; the `--with-instructions`
  section works regardless.
- Auto-detection of the calling agent is reliable for Claude Code; pass `--invoker` for
  Codex and Gemini.
- The `gen_ai.usage.cache_read.input_tokens` attribute name follows the OpenTelemetry
  GenAI conventions as drafted; check it before exporting to an OTel backend.
- Not affiliated with Anthropic, OpenAI, Google or DeepSeek.

## License

[MIT](LICENSE) © 2026 Muthusankar
