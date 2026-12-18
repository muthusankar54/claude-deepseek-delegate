#!/usr/bin/env python3
"""
delegate.py - hand well-specified implementation tasks to DeepSeek from any coding
agent (Claude Code, OpenAI Codex, Gemini CLI), with tracing, cost and quality tracking.

The calling agent stays the lead: it writes the spec, picks the files, reviews the
diff, runs the tests and records a verdict. DeepSeek only writes the code.

Subcommands
  run      send a spec + context files to DeepSeek; get a git-checked diff back
  verdict  record the calling agent's review of a run (match score, tests, accept)
  judge    score a run with an LLM-as-judge from a different model family
  stats    usage, cost, latency, success and match-score summary
  trace    show the spans recorded for a run or a task

Every run writes OpenTelemetry-shaped span records (JSONL) to <repo>/.deepseek/trace.jsonl
and, when writable, to $DSD_HOME/trace.jsonl (default ~/.deepseek-delegate).

Environment
  DEEPSEEK_API_KEY   required for `run` (and for `judge --provider deepseek`)
  DSD_MODEL          default model for `run`        (else deepseek-flash)
  DSD_BASE_URL       DeepSeek base URL               (else https://api.deepseek.com)
  DSD_HOME           global trace/config directory   (else ~/.deepseek-delegate)
  DSD_INVOKER        claude | openai | gemini | other (else auto-detected)

Exit codes
  0 ok                       4 no usable edits / response cut off
  1 usage or IO error        5 an edit block did not match the files
  2 blocked by secret guard  6 git apply --check failed
  3 API error                7 round cap reached for this task (escalate)
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import difflib
import fnmatch
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

VERSION = "1.0.0"
TOOL = "deepseek_delegate"
DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-flash"
REPO_DIR = ".deepseek"
NOTE_MARKER = "NOTE(deepseek):"
SKILL_DIR = Path(__file__).resolve().parent.parent
PRICES_FILE = SKILL_DIR / "references" / "prices.json"

# --------------------------------------------------------------------------- errors


class ToolError(Exception):
    """A failure with an exit code and a message meant for the calling agent."""

    def __init__(self, message: str, code: int, kind: str = "error") -> None:
        super().__init__(message)
        self.code = code
        self.kind = kind


# --------------------------------------------------------------------------- secret guard

BLOCKED_NAME_PATTERNS = (
    ".env", ".env.*", "*.env", ".npmrc", ".pypirc", ".netrc",
    "local.properties", "keystore.properties", "signing.properties",
    "google-services.json", "googleservice-info.plist",
    "*.jks", "*.keystore", "*.p12", "*.pfx", "*.pem", "*.key", "*.crt",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "*secret*", "*credential*",
    "*.apk", "*.aab", "*.ipa", "*.sqlite", "*.db",
)

SECRET_CONTENT_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("sk- API key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("hard-coded credential", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|auth[_-]?token|access[_-]?token|"
        r"store_?password|key_?password)\b\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']")),
)


def is_blocked_name(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name.lower()
    return any(fnmatch.fnmatch(name, pattern) for pattern in BLOCKED_NAME_PATTERNS)


def find_secret(text: str) -> tuple[str, int] | None:
    """(kind, line number) of the first secret-looking match. The match is never returned."""
    for kind, pattern in SECRET_CONTENT_PATTERNS:
        match = pattern.search(text)
        if match:
            return kind, text.count("\n", 0, match.start()) + 1
    return None


def guard_text(label: str, text: str) -> None:
    hit = find_secret(text)
    if hit:
        kind, line = hit
        raise ToolError(f"{label}:{line}: looks like a {kind}; remove it before anything is "
                        "sent to an external model", 2, "secret_blocked")


def check_model_path(raw: str) -> str:
    """Validate a path written by a model: relative, inside the repo, not a secret file."""
    path = raw.strip().strip("`'\"").strip()
    pure = PurePosixPath(path)
    if not path or pure.is_absolute() or ".." in pure.parts or pure.parts[0] == ".git":
        raise ToolError(f"DeepSeek wrote an unsafe path: {raw!r}", 5, "unsafe_path")
    if is_blocked_name(path):
        raise ToolError(f"DeepSeek tried to write a blocked file: {path}", 2, "secret_blocked")
    return pure.as_posix()


# --------------------------------------------------------------------------- repo + context


def git(root: Path | None, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def repo_root() -> Path:
    result = git(None, "rev-parse", "--show-toplevel")
    if result.returncode != 0:
        raise ToolError("not inside a git repository", 1, "usage")
    return Path(result.stdout.strip()).resolve()


def to_repo_path(root: Path, raw: str) -> str:
    path = Path(raw)
    full = (path if path.is_absolute() else Path.cwd() / path).resolve()
    try:
        rel = full.relative_to(root)
    except ValueError:
        raise ToolError(f"{raw}: outside the repository", 2, "secret_blocked") from None
    if rel.parts and rel.parts[0] == ".git":
        raise ToolError(f"{raw}: inside .git", 2, "secret_blocked")
    return rel.as_posix()


def load_context(root: Path, raw_paths: list[str], max_bytes: int) -> dict[str, str]:
    files: dict[str, str] = {}
    total = 0
    for raw in raw_paths:
        rel = to_repo_path(root, raw)
        if rel in files:
            continue
        full = root / rel
        if not full.is_file():
            raise ToolError(f"{raw}: not a file", 1, "usage")
        if is_blocked_name(rel):
            raise ToolError(f"{rel}: blocked by name (secrets and binaries are never sent)",
                            2, "secret_blocked")
        if git(root, "check-ignore", "-q", "--", rel).returncode == 0:
            raise ToolError(f"{rel}: git-ignored files are never sent", 2, "secret_blocked")
        data = full.read_bytes()
        if b"\0" in data:
            raise ToolError(f"{rel}: binary file", 2, "secret_blocked")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolError(f"{rel}: not UTF-8 text", 2, "secret_blocked") from None
        guard_text(rel, text)
        total += len(data)
        files[rel] = text
    if total > max_bytes:
        raise ToolError(f"context is {total:,} bytes, over --max-context-bytes {max_bytes:,}; "
                        "send fewer files", 1, "usage")
    return files


def read_text_arg(path: str | None, label: str) -> str | None:
    if path is None:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ToolError(f"{label}: {exc}", 1, "usage") from None
    guard_text(label, text)
    return text


# --------------------------------------------------------------------------- spec


ACCEPTANCE_HEADING = re.compile(r"^#{1,6}\s*acceptance(?:\s+criteria)?\b", re.IGNORECASE)
BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?(?P<text>\S.*)$")


def parse_acceptance_criteria(spec: str) -> list[dict[str, str]]:
    """Bullets under an '## Acceptance criteria' heading become AC1, AC2, ..."""
    criteria: list[dict[str, str]] = []
    inside = False
    for line in spec.splitlines():
        if ACCEPTANCE_HEADING.match(line):
            inside = True
            continue
        if inside and line.lstrip().startswith("#"):
            break
        if inside:
            match = BULLET.match(line)
            if match:
                criteria.append({"id": f"AC{len(criteria) + 1}", "text": match["text"].strip()})
    return criteria


# --------------------------------------------------------------------------- tracing


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def dsd_home() -> Path:
    return Path(os.environ.get("DSD_HOME") or Path.home() / ".deepseek-delegate")


@dataclass
class Span:
    name: str
    trace_id: str
    parent_span_id: str | None
    attributes: dict[str, Any] = field(default_factory=dict)
    span_id: str = field(default_factory=lambda: secrets.token_hex(8))
    start: str = field(default_factory=now_iso)
    _t0: float = field(default_factory=time.monotonic)
    status: str = "ok"
    error: str | None = None

    def set(self, **attrs: Any) -> None:
        self.attributes.update({k: v for k, v in attrs.items() if v is not None})

    def record(self) -> dict[str, Any]:
        return {
            "schema": f"{TOOL}/1",
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "start": self.start,
            "end": now_iso(),
            "duration_ms": round((time.monotonic() - self._t0) * 1000, 1),
            "status": self.status,
            "error": self.error,
            "attributes": self.attributes,
        }


class Tracer:
    """Writes one JSON line per finished span to each sink. Sink failures never fail a run."""

    def __init__(self, sinks: list[Path], trace_id: str | None = None) -> None:
        self.sinks = sinks
        self.trace_id = trace_id or secrets.token_hex(16)
        self.warned: set[Path] = set()

    @contextlib.contextmanager
    def span(self, name: str, parent: Span | None = None, **attrs: Any) -> Iterator[Span]:
        span = Span(name, self.trace_id, parent.span_id if parent else None)
        span.set(**attrs)
        try:
            yield span
        except ToolError as exc:
            span.status, span.error = "error", str(exc)
            span.set(**{"error.type": exc.kind, f"{TOOL}.exit_code": exc.code})
            raise
        except BaseException as exc:
            span.status, span.error = "error", f"{type(exc).__name__}: {exc}"
            span.set(**{"error.type": type(exc).__name__})
            raise
        finally:
            self.write(span.record())

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        for sink in self.sinks:
            try:
                sink.parent.mkdir(parents=True, exist_ok=True)
                with sink.open("a", encoding="utf-8") as handle:
                    handle.write(line)
            except OSError as exc:
                if sink not in self.warned:
                    self.warned.add(sink)
                    print(f"warning: trace not written to {sink}: {exc.strerror}", file=sys.stderr)


def trace_sinks(root: Path) -> list[Path]:
    return [root / REPO_DIR / "trace.jsonl", dsd_home() / "trace.jsonl"]


def read_records(paths: list[Path]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in paths:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = (record.get("trace_id", ""), record.get("span_id", ""))
            if key not in seen:
                seen.add(key)
                records.append(record)
    return records


def detect_invoker() -> str:
    explicit = os.environ.get("DSD_INVOKER", "").strip().lower()
    if explicit:
        return explicit
    if os.environ.get("CLAUDECODE") or os.environ.get("CLAUDE_CODE_ENTRYPOINT"):
        return "claude"
    if os.environ.get("GEMINI_CLI") or os.environ.get("GEMINI_CLI_IDE_SERVER_PORT"):
        return "gemini"
    if any(k.startswith("CODEX_") for k in os.environ):
        return "openai"
    return "unknown"


# --------------------------------------------------------------------------- pricing


def load_prices() -> dict[str, Any]:
    override = dsd_home() / "prices.json"
    for path in (override, PRICES_FILE):
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                print(f"warning: ignoring unreadable price file {path}", file=sys.stderr)
    return {"models": {}}


def is_peak(prices: dict[str, Any], when: dt.datetime) -> bool:
    windows = prices.get("peak_windows_utc", [])
    if when.weekday() >= 5:
        return False
    minutes = when.hour * 60 + when.minute
    for window in windows:
        start_h, start_m = map(int, window[0].split(":"))
        end_h, end_m = map(int, window[1].split(":"))
        if start_h * 60 + start_m <= minutes < end_h * 60 + end_m:
            return True
    return False


def estimate_cost(prices: dict[str, Any], model: str, usage: dict[str, Any],
                  when: dt.datetime) -> tuple[float | None, str]:
    """USD estimate from a versioned price table. Returns (cost or None, tier)."""
    table = prices.get("models", {})
    entry = table.get(model) or next(
        (v for k, v in table.items() if model.startswith(k)), None)
    if not entry:
        return None, "unknown"
    tier = "peak" if is_peak(prices, when) else "off_peak"
    rates = entry.get(tier) or entry.get("off_peak") or {}
    prompt = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
    hit = int(usage.get("prompt_cache_hit_tokens") or 0)
    miss = int(usage.get("prompt_cache_miss_tokens") or max(prompt - hit, 0))
    out = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
    cost = (hit * rates.get("input_cache_hit", 0) + miss * rates.get("input_cache_miss", 0)
            + out * rates.get("output", 0)) / 1_000_000
    return round(cost, 8), tier


# --------------------------------------------------------------------------- HTTP


def post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float,
              retries: int = 3) -> dict[str, Any]:
    payload = json.dumps(body).encode("utf-8")
    for attempt in range(retries + 1):
        request = urllib.request.Request(
            url, data=payload, method="POST",
            headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                time.sleep(float(retry_after) if retry_after and retry_after.isdigit()
                           else 2 ** (attempt + 1))
                continue
            raise ToolError(f"HTTP {exc.code} from {url}: {detail}", 3, f"http_{exc.code}") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt < retries:
                time.sleep(2 ** (attempt + 1))
                continue
            raise ToolError(f"{url} unreachable: {exc}", 3, "network") from None
    raise ToolError("retries exhausted", 3, "network")


ApiFn = Callable[..., dict]


def call_openai_compatible(*, base_url: str, api_key: str, model: str,
                           messages: list[dict[str, str]], max_tokens: int, timeout: float,
                           extra_body: dict[str, Any] | None = None) -> dict:
    body: dict[str, Any] = {"model": model, "messages": messages,
                            "max_tokens": max_tokens, "stream": False, "temperature": 0.0}
    body.update(extra_body or {})
    return post_json(base_url.rstrip("/") + "/chat/completions",
                     {"Authorization": f"Bearer {api_key}"}, body, timeout)


def call_anthropic(*, base_url: str, api_key: str, model: str,
                   messages: list[dict[str, str]], max_tokens: int, timeout: float,
                   extra_body: dict[str, Any] | None = None) -> dict:
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    chat = [m for m in messages if m["role"] != "system"]
    body: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "messages": chat}
    if system:
        body["system"] = system
    body.update(extra_body or {})
    raw = post_json(base_url.rstrip("/") + "/v1/messages",
                    {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, body, timeout)
    text = "".join(part.get("text", "") for part in raw.get("content", [])
                   if part.get("type") == "text")
    usage = raw.get("usage") or {}
    return {"id": raw.get("id"), "model": raw.get("model", model),
            "choices": [{"finish_reason": raw.get("stop_reason"),
                         "message": {"content": text}}],
            "usage": {"prompt_tokens": usage.get("input_tokens"),
                      "completion_tokens": usage.get("output_tokens"),
                      "prompt_cache_hit_tokens": usage.get("cache_read_input_tokens") or 0}}


# --------------------------------------------------------------------------- prompt

IMPLEMENTER_PROMPT = """\
You are the implementer on a two-person team. The lead engineer (another AI or a human) \
wrote the spec and picked the files. They will review your work, run the build and tests, \
and score it against the acceptance criteria.

Reply with edit blocks only, in exactly this format (one block per change, as many as needed):

FILE: path/relative/to/repo/root.ext
<<<<<<< SEARCH
exact lines copied from the current file
=======
the lines that replace them
>>>>>>> REPLACE

Rules:
- SEARCH must copy the current file text exactly, character for character, including \
indentation, and must match exactly one place in that file. Include just enough \
surrounding lines to make it unique. Keep blocks small.
- To create a new file, leave SEARCH empty and put the whole file in REPLACE.
- Only edit files you were shown, or create new files the spec asks for.
- Satisfy every acceptance criterion. Do exactly what the spec says: no unrelated \
refactors, renames or reformatting.
- Follow the existing code style, naming and package layout.
- If the spec is ambiguous or a criterion cannot be met, make the smallest reasonable \
choice and add a code comment containing `NOTE(deepseek):` with the criterion id and reason.
- No explanations, no markdown fences, nothing outside the edit blocks.
"""


def build_messages(spec: str, criteria: list[dict[str, str]], files: dict[str, str],
                   feedback: str | None, previous: str | None) -> list[dict[str, str]]:
    parts = ["# Spec\n", spec.strip(), "\n"]
    if criteria:
        parts.append("\n# Acceptance criteria (you will be scored on each)\n")
        parts += [f"- {c['id']}: {c['text']}\n" for c in criteria]
    parts.append("\n# Files\n")
    if not files:
        parts.append("(no existing files; create what the spec asks for)\n")
    for path, text in files.items():
        parts.append(f'<file path="{path}">\n{text}')
        if not text.endswith("\n"):
            parts.append("\n")
        parts.append("</file>\n\n")
    if previous:
        parts += ["# Your previous attempt (NOT applied; the files above are current)\n",
                  previous.strip(), "\n\n"]
    if feedback:
        parts += ["# Feedback on your previous attempt (fix these)\n", feedback.strip(), "\n"]
    return [{"role": "system", "content": IMPLEMENTER_PROMPT},
            {"role": "user", "content": "".join(parts)}]


def render_messages(messages: list[dict[str, str]]) -> str:
    return "\n\n".join(f"===== {m['role'].upper()} =====\n{m['content']}" for m in messages)


# --------------------------------------------------------------------------- edits -> diff

BLOCK_RE = re.compile(
    r"^FILE:[ \t]*(?P<path>[^\n]+?)[ \t]*\n"
    r"<<<<<<< SEARCH[ \t]*\n(?P<search>.*?)"
    r"^=======[ \t]*\n(?P<replace>.*?)"
    r"^>>>>>>> REPLACE[ \t]*$",
    re.MULTILINE | re.DOTALL,
)


@dataclass(frozen=True)
class Edit:
    path: str
    search: str
    replace: str


def parse_edits(text: str) -> list[Edit]:
    return [Edit(m["path"], m["search"], m["replace"]) for m in BLOCK_RE.finditer(text)]


def apply_edits(root: Path, files: dict[str, str],
                edits: list[Edit]) -> dict[str, tuple[str | None, str]]:
    """Apply edits in memory. Returns {path: (original or None if new, new text)}."""
    originals: dict[str, str | None] = {}
    current: dict[str, str] = {}
    no_final_newline: set[str] = set()
    for index, edit in enumerate(edits, 1):
        path = check_model_path(edit.path)
        where = f"edit {index} ({path})"
        if path not in current:
            if path in files:
                original = files[path]
                work = original
                if original and not original.endswith("\n"):
                    no_final_newline.add(path)
                    work = original + "\n"
                originals[path], current[path] = original, work
            elif (root / path).exists():
                raise ToolError(f"{where}: this file was not sent as context, so it cannot be "
                                "edited; add it with -f and rerun", 5, "edit_unseen_file")
            else:
                originals[path], current[path] = None, ""
        text = current[path]
        if edit.search == "":
            if text:
                raise ToolError(f"{where}: empty SEARCH, but the file already has content",
                                5, "edit_mismatch")
            current[path] = edit.replace
            continue
        count = text.count(edit.search)
        if count == 0:
            first = edit.search.strip().splitlines()[0][:80] if edit.search.strip() else ""
            raise ToolError(f"{where}: SEARCH text not found (starts with {first!r})",
                            5, "edit_mismatch")
        if count > 1:
            raise ToolError(f"{where}: SEARCH text matches {count} places; it must be unique",
                            5, "edit_ambiguous")
        current[path] = text.replace(edit.search, edit.replace, 1)

    changes: dict[str, tuple[str | None, str]] = {}
    for path, text in current.items():
        if path in no_final_newline and text.endswith("\n"):
            text = text[:-1]
        original = originals[path]
        if original is None or text != original:
            changes[path] = (original, text)
    return changes


def make_diff(changes: dict[str, tuple[str | None, str]]) -> str:
    out: list[str] = []
    for path, (old, new) in sorted(changes.items()):
        before = [] if old is None else old.splitlines(keepends=True)
        after = new.splitlines(keepends=True)
        out.append(f"diff --git a/{path} b/{path}\n")
        if old is None:
            out.append("new file mode 100644\n")
        from_name = "/dev/null" if old is None else f"a/{path}"
        for line in difflib.unified_diff(before, after, from_name, f"b/{path}", n=3):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def diff_stats(diff: str) -> dict[str, list[int]]:
    stats: dict[str, list[int]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("diff --git a/"):
            path = line.split(" b/", 1)[1]
            stats[path] = [0, 0]
        elif path and line.startswith("+") and not line.startswith("+++"):
            stats[path][0] += 1
        elif path and line.startswith("-") and not line.startswith("---"):
            stats[path][1] += 1
    return stats


# --------------------------------------------------------------------------- run


def emit(result: dict[str, Any], as_json: bool, lines: list[str]) -> None:
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print("\n".join(lines))


def previous_rounds(root: Path, task_id: str) -> int:
    return sum(1 for r in read_records([root / REPO_DIR / "trace.jsonl"])
               if r.get("name") == f"{TOOL}.run"
               and r.get("attributes", {}).get(f"{TOOL}.task_id") == task_id)


def cmd_run(args: argparse.Namespace, api: ApiFn) -> int:
    root = repo_root()
    tracer = Tracer(trace_sinks(root))
    run_id = secrets.token_hex(6)
    task_id = args.task_id or run_id
    invoker = args.invoker or detect_invoker()
    round_no = previous_rounds(root, task_id) + 1
    run_dir = root / REPO_DIR / "runs" / run_id
    result: dict[str, Any] = {"status": "error", "run_id": run_id, "task_id": task_id,
                              "round": round_no, "invoker": invoker,
                              "trace_id": tracer.trace_id, "artifacts": str(run_dir)}
    prefix = f"{TOOL}."
    try:
        with tracer.span(f"{TOOL}.run", **{
                f"{prefix}version": VERSION, f"{prefix}run_id": run_id,
                f"{prefix}task_id": task_id, f"{prefix}round": round_no,
                f"{prefix}invoker": invoker, f"{prefix}repo": root.name,
                f"{prefix}apply": args.apply, "gen_ai.request.model": args.model}) as root_span:
            if round_no > args.max_rounds:
                raise ToolError(f"task {task_id} already had {round_no - 1} round(s), over "
                                f"--max-rounds {args.max_rounds}: implement it yourself or "
                                "escalate to a stronger model", 7, "round_cap")

            with tracer.span(f"{TOOL}.context", root_span) as span:
                spec = read_text_arg(args.spec, "spec") or ""
                if not spec.strip():
                    raise ToolError("spec is empty", 1, "usage")
                criteria = parse_acceptance_criteria(spec)
                feedback = read_text_arg(args.feedback, "feedback")
                previous = read_text_arg(args.previous_diff, "previous-diff")
                files = load_context(root, args.files, args.max_context_bytes)
                messages = build_messages(spec, criteria, files, feedback, previous)
                prompt_text = render_messages(messages)
                run_dir.mkdir(parents=True, exist_ok=True)
                (run_dir / "prompt.md").write_text(prompt_text, encoding="utf-8")
                (run_dir / "spec.md").write_text(spec, encoding="utf-8")
                span.set(**{f"{prefix}context_files": len(files),
                            f"{prefix}context_bytes": sum(len(t.encode()) for t in files.values()),
                            f"{prefix}acceptance_criteria": len(criteria),
                            f"{prefix}has_feedback": feedback is not None})
            result["acceptance_criteria"] = criteria

            if args.dry_run:
                result.update(status="dry_run", prompt=str(run_dir / "prompt.md"),
                              estimated_prompt_tokens=len(prompt_text) // 4)
                root_span.set(**{f"{prefix}status": "dry_run"})
                emit(result, args.json, [
                    f"context: {len(files)} file(s), {len(criteria)} acceptance criteria, "
                    f"~{len(prompt_text) // 4:,} prompt tokens (estimate)",
                    f"prompt:  {run_dir / 'prompt.md'}", "dry run: no API call made"])
                return 0

            api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
            if not api_key:
                raise ToolError("DEEPSEEK_API_KEY is not set", 1, "usage")

            started = dt.datetime.now(dt.timezone.utc)
            with tracer.span(f"chat {args.model}", root_span, **{
                    "gen_ai.operation.name": "chat", "gen_ai.provider.name": "deepseek",
                    "gen_ai.request.model": args.model, "gen_ai.request.max_tokens": args.max_tokens,
                    "gen_ai.request.temperature": 0.0, "server.address": args.base_url}) as span:
                response = api(base_url=args.base_url, api_key=api_key, model=args.model,
                               messages=messages, max_tokens=args.max_tokens,
                               timeout=args.timeout, extra_body=args.extra_body)
                try:
                    choice = response["choices"][0]
                    message = choice["message"]
                    content = message.get("content") or ""
                except (KeyError, IndexError, TypeError):
                    raise ToolError(f"unexpected API response: {json.dumps(response)[:300]}",
                                    3, "bad_response") from None
                usage = response.get("usage") or {}
                model = response.get("model", args.model)
                cost, tier = estimate_cost(load_prices(), model, usage, started)
                reasoning = message.get("reasoning_content") or ""
                span.set(**{
                    "gen_ai.response.model": model, "gen_ai.response.id": response.get("id"),
                    "gen_ai.response.finish_reasons": [choice.get("finish_reason")],
                    "gen_ai.usage.input_tokens": usage.get("prompt_tokens"),
                    "gen_ai.usage.output_tokens": usage.get("completion_tokens"),
                    "gen_ai.usage.cache_read.input_tokens": usage.get("prompt_cache_hit_tokens"),
                    f"{prefix}reasoning_chars": len(reasoning) or None,
                    f"{prefix}cost_usd": cost, f"{prefix}price_tier": tier})
            (run_dir / "response.md").write_text(content, encoding="utf-8")
            if reasoning:
                (run_dir / "reasoning.md").write_text(reasoning, encoding="utf-8")
            result["usage"] = {
                "model": model, "input_tokens": usage.get("prompt_tokens"),
                "cache_hit_tokens": usage.get("prompt_cache_hit_tokens", 0),
                "output_tokens": usage.get("completion_tokens"),
                "latency_s": round((dt.datetime.now(dt.timezone.utc) - started).total_seconds(), 2),
                "cost_usd_estimate": cost, "price_tier": tier}
            root_span.set(**{"gen_ai.response.model": model,
                             "gen_ai.usage.input_tokens": usage.get("prompt_tokens"),
                             "gen_ai.usage.output_tokens": usage.get("completion_tokens"),
                             "gen_ai.usage.cache_read.input_tokens":
                                 usage.get("prompt_cache_hit_tokens"),
                             f"{prefix}cost_usd": cost})

            with tracer.span(f"{TOOL}.edits", root_span) as span:
                if choice.get("finish_reason") == "length":
                    raise ToolError("response was cut off at --max-tokens; raise it or split "
                                    "the task", 4, "truncated")
                edits = parse_edits(content)
                span.set(**{f"{prefix}edit_blocks": len(edits)})
                if not edits:
                    raise ToolError("no SEARCH/REPLACE blocks in the response; see "
                                    f"{run_dir / 'response.md'}", 4, "no_edits")
                changes = apply_edits(root, files, edits)
                if not changes:
                    raise ToolError("the edits change nothing", 4, "no_change")

            with tracer.span(f"{TOOL}.check", root_span) as span:
                diff = make_diff(changes)
                diff_path = run_dir / "diff.patch"
                diff_path.write_text(diff, encoding="utf-8")
                check = git(root, "apply", "--check", "--whitespace=nowarn", str(diff_path))
                if check.returncode != 0:
                    raise ToolError(f"git apply --check failed:\n{check.stderr.strip()}",
                                    6, "check_failed")
                stats = diff_stats(diff)
                notes = [line[1:].strip() for line in diff.splitlines()
                         if line.startswith("+") and NOTE_MARKER in line]
                added = sum(a for a, _ in stats.values())
                removed = sum(r for _, r in stats.values())
                span.set(**{f"{prefix}files_changed": len(stats), f"{prefix}lines_added": added,
                            f"{prefix}lines_removed": removed, f"{prefix}notes": len(notes)})

            if args.apply:
                with tracer.span(f"{TOOL}.apply", root_span):
                    applied = git(root, "apply", "--whitespace=nowarn", str(diff_path))
                    if applied.returncode != 0:
                        raise ToolError(f"git apply failed:\n{applied.stderr.strip()}",
                                        6, "apply_failed")

            files_out = [{"path": p, "added": a, "removed": r, "new": changes[p][0] is None}
                         for p, (a, r) in stats.items()]
            result.update(status="ok", diff=str(diff_path), applied=args.apply,
                          files=files_out, notes=notes, edit_blocks=len(edits),
                          next_steps=[
                              "Review the diff against each acceptance criterion; read every "
                              "NOTE(deepseek) first.",
                              *([] if args.apply else [f"Apply: git apply {diff_path}"]),
                              "Run the project's build and tests.",
                              f"Record the review: delegate.py verdict {run_id} --match <0-1> "
                              "--tests pass|fail --accepted yes|no",
                              f"If it failed: delegate.py run ... --task-id {task_id} "
                              "--feedback <errors file>"])
            root_span.set(**{f"{prefix}status": "ok", f"{prefix}files_changed": len(stats),
                             f"{prefix}lines_added": added, f"{prefix}lines_removed": removed,
                             f"{prefix}notes": len(notes),
                             f"{prefix}acceptance_criteria": len(criteria)})
    except ToolError as exc:
        result.update(status="error", exit_code=exc.code, error=str(exc), error_type=exc.kind,
                      next_steps=_error_next_steps(exc, task_id))
        emit(result, args.json, [f"error: {exc}"] + [f"next:    {s}" for s in result["next_steps"]])
        return exc.code

    usage_line = result["usage"]
    lines = [
        f"run:     {run_id} (task {task_id}, round {round_no}, invoker {invoker})",
        f"model:   {usage_line['model']} in {usage_line['latency_s']}s · in "
        f"{usage_line['input_tokens']} (cache hit {usage_line['cache_hit_tokens']}) · out "
        f"{usage_line['output_tokens']} · ~${usage_line['cost_usd_estimate'] or 0:.5f} "
        f"({usage_line['price_tier']})",
        f"edits:   {len(edits)} block(s) in {len(stats)} file(s), +{added} -{removed}"]
    lines += [f"         {f['path']}  +{f['added']} -{f['removed']}{'  (new)' if f['new'] else ''}"
              for f in files_out]
    lines += [f"note:    {note}" for note in notes]
    lines += [f"diff:    {diff_path}  (git apply --check: OK)",
              f"applied: {'yes' if args.apply else 'no'}"]
    lines += [f"next:    {step}" for step in result["next_steps"]]
    emit(result, args.json, lines)
    return 0


def _error_next_steps(exc: ToolError, task_id: str) -> list[str]:
    retry = f"delegate.py run ... --task-id {task_id} --feedback <file with this error>"
    hints = {
        5: ["Edit blocks did not match. Rerun with the error as feedback: " + retry,
            "If the same edit fails twice, make that change yourself."],
        6: ["The diff does not apply to the working tree; check for local edits, then " + retry],
        4: ["Split the task into smaller specs or raise --max-tokens, then rerun."],
        7: ["Round cap reached: implement the change yourself, or once, on the same "
            f"--task-id {task_id}, rerun with --model deepseek-v4-pro --max-rounds 4."],
        2: ["Remove the secret or leave that file out; never send it to an external model."],
        3: ["API problem: check DEEPSEEK_API_KEY, network access to api.deepseek.com, "
            "and DeepSeek status; retry later."],
    }
    return hints.get(exc.code, ["Fix the usage error and rerun."])


# --------------------------------------------------------------------------- verdict


def find_run(records: list[dict[str, Any]], run_id: str) -> dict[str, Any]:
    for record in records:
        if (record.get("name") == f"{TOOL}.run"
                and record.get("attributes", {}).get(f"{TOOL}.run_id") == run_id):
            return record
    raise ToolError(f"run {run_id} not found in the trace", 1, "usage")


def cmd_verdict(args: argparse.Namespace) -> int:
    root = repo_root()
    run = find_run(read_records(trace_sinks(root)), args.run_id)
    attrs = run["attributes"]
    criteria_total = int(attrs.get(f"{TOOL}.acceptance_criteria") or 0)
    met = [c for c in (args.met or "").split(",") if c]
    unmet = [c for c in (args.unmet or "").split(",") if c]
    match = args.match
    if match is None and (met or unmet):
        match = len(met) / max(len(met) + len(unmet), 1)
    if match is None:
        raise ToolError("give --match <0-1>, or --met/--unmet criterion ids", 1, "usage")
    if not 0.0 <= match <= 1.0:
        raise ToolError("--match must be between 0 and 1", 1, "usage")
    notes = (args.notes or "")[:1000]
    guard_text("verdict notes", notes)
    tracer = Tracer(trace_sinks(root), trace_id=run["trace_id"])
    with tracer.span(f"{TOOL}.verdict", **{
            f"{TOOL}.run_id": args.run_id, f"{TOOL}.task_id": attrs.get(f"{TOOL}.task_id"),
            f"{TOOL}.reviewer": args.reviewer or detect_invoker(),
            f"{TOOL}.match_score": round(match, 3), f"{TOOL}.criteria_met": met or None,
            f"{TOOL}.criteria_unmet": unmet or None,
            f"{TOOL}.criteria_total": criteria_total or None,
            f"{TOOL}.tests": args.tests, f"{TOOL}.accepted": args.accepted == "yes",
            f"{TOOL}.notes": notes or None}):
        pass
    print(f"verdict recorded for run {args.run_id}: match {match:.2f}, tests {args.tests}, "
          f"accepted {args.accepted}")
    return 0


# --------------------------------------------------------------------------- judge

JUDGE_PROVIDERS: dict[str, dict[str, Any]] = {
    "anthropic": {"base_url": "https://api.anthropic.com", "key_env": "ANTHROPIC_API_KEY",
                  "model": "claude-sonnet-5-5", "family": "claude", "api": call_anthropic},
    "openai": {"base_url": "https://api.openai.com/v1", "key_env": "OPENAI_API_KEY",
               "model": None, "family": "gpt", "api": call_openai_compatible},
    "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
               "key_env": "GEMINI_API_KEY", "model": None, "family": "gemini",
               "api": call_openai_compatible},
    "deepseek": {"base_url": DEFAULT_BASE_URL, "key_env": "DEEPSEEK_API_KEY",
                 "model": "deepseek-v4-pro", "family": "deepseek", "api": call_openai_compatible},
}

JUDGE_PROMPT = """\
You are a strict, impartial code reviewer acting as a judge. Another model implemented a \
change from a spec. Judge ONLY the diff against the spec and its acceptance criteria. \
Do not reward length, confidence or comments; reward correct, minimal, in-scope changes.

Score each dimension as an integer 0-4:
- spec_compliance: does the change do what the spec asks? (4 = fully, 0 = not at all)
- correctness: is the code logically correct, including edge cases the spec names?
- scope_discipline: only what was asked, no unrelated edits? (4 = none unrelated)
- style_consistency: matches the surrounding code's style, naming and idioms?

For every acceptance criterion give met true/false and one sentence of evidence that \
quotes or points at the diff. If there are no criteria, return an empty list. When you \
quote code inside a JSON string, use single quotes or escape double quotes as \\" so the \
reply stays valid JSON.

Reply with one JSON object and nothing else:
{"criteria":[{"id":"AC1","met":true,"evidence":"..."}],
 "scores":{"spec_compliance":0,"correctness":0,"scope_discipline":0,"style_consistency":0},
 "verdict":"accept|revise|reject","summary":"one or two sentences"}
"""


def extract_json(text: str) -> dict[str, Any]:
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ToolError("judge reply had no JSON object", 4, "judge_bad_json")
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError as exc:
        raise ToolError(f"judge reply was not valid JSON: {exc}", 4, "judge_bad_json") from None


def judge_score(parsed: dict[str, Any]) -> tuple[float, float | None, float]:
    """(overall 0-1, criteria ratio or None, rubric mean 0-1)."""
    scores = parsed.get("scores") or {}
    values = [max(0, min(4, int(v))) for v in scores.values() if isinstance(v, (int, float))]
    rubric = statistics.mean(values) / 4 if values else 0.0
    criteria = parsed.get("criteria") or []
    ratio = (sum(1 for c in criteria if c.get("met")) / len(criteria)) if criteria else None
    overall = rubric if ratio is None else 0.5 * ratio + 0.5 * rubric
    return round(overall, 3), (round(ratio, 3) if ratio is not None else None), round(rubric, 3)


def cmd_judge(args: argparse.Namespace, api_override: ApiFn | None = None) -> int:
    root = repo_root()
    run = find_run(read_records(trace_sinks(root)), args.run_id)
    run_dir = root / REPO_DIR / "runs" / args.run_id
    diff_path, spec_path = run_dir / "diff.patch", run_dir / "spec.md"
    if not diff_path.is_file() or not spec_path.is_file():
        raise ToolError(f"run {args.run_id} has no diff to judge", 1, "usage")
    provider = JUDGE_PROVIDERS[args.provider]
    model = args.model or os.environ.get("DSD_JUDGE_MODEL") or provider["model"]
    if not model:
        raise ToolError(f"--model is required for --provider {args.provider}", 1, "usage")
    api_key = os.environ.get(provider["key_env"], "").strip()
    if not api_key:
        raise ToolError(f"{provider['key_env']} is not set", 1, "usage")
    spec = spec_path.read_text(encoding="utf-8")
    diff = diff_path.read_text(encoding="utf-8")
    tests_log = read_text_arg(args.tests_log, "tests-log")
    criteria = parse_acceptance_criteria(spec)
    body = ["# Spec\n", spec.strip(), "\n"]
    if criteria:
        body += ["\n# Acceptance criteria\n"] + [f"- {c['id']}: {c['text']}\n" for c in criteria]
    body += ["\n# Diff\n", diff]
    if tests_log:
        body += ["\n# Build/test output\n", tests_log[-8000:]]
    user = "".join(body)
    guard_text("judge input", user)
    self_preference = provider["family"] == "deepseek"
    tracer = Tracer(trace_sinks(root), trace_id=run["trace_id"])
    call = api_override or provider["api"]
    with tracer.span(f"{TOOL}.judge", **{
            f"{TOOL}.run_id": args.run_id,
            f"{TOOL}.task_id": run["attributes"].get(f"{TOOL}.task_id"),
            "gen_ai.operation.name": "chat", "gen_ai.provider.name": args.provider,
            "gen_ai.request.model": model,
            f"{TOOL}.judge.self_preference_risk": self_preference}) as span:
        started = dt.datetime.now(dt.timezone.utc)
        json_mode = ({"response_format": {"type": "json_object"}}
                     if provider["api"] is call_openai_compatible else None)
        response = call(base_url=args.base_url or provider["base_url"], api_key=api_key,
                        model=model, messages=[{"role": "system", "content": JUDGE_PROMPT},
                                               {"role": "user", "content": user}],
                        max_tokens=args.max_tokens, timeout=args.timeout, extra_body=json_mode)
        content = response["choices"][0]["message"].get("content") or ""
        (run_dir / f"judge-{args.provider}.raw.md").write_text(content, encoding="utf-8")
        parsed = extract_json(content)
        overall, ratio, rubric = judge_score(parsed)
        usage = response.get("usage") or {}
        cost, _ = (estimate_cost(load_prices(), response.get("model", model), usage, started)
                   if args.provider == "deepseek" else (None, "unknown"))
        span.set(**{"gen_ai.response.model": response.get("model", model),
                    "gen_ai.usage.input_tokens": usage.get("prompt_tokens"),
                    "gen_ai.usage.output_tokens": usage.get("completion_tokens"),
                    f"{TOOL}.judge.score": overall, f"{TOOL}.judge.criteria_ratio": ratio,
                    f"{TOOL}.judge.rubric": rubric,
                    f"{TOOL}.judge.scores": parsed.get("scores"),
                    f"{TOOL}.judge.verdict": parsed.get("verdict"),
                    f"{TOOL}.judge.unmet": [c.get("id") for c in parsed.get("criteria") or []
                                            if not c.get("met")] or None,
                    f"{TOOL}.cost_usd": cost})
    (run_dir / f"judge-{args.provider}.json").write_text(
        json.dumps(parsed, indent=2), encoding="utf-8")
    output = {"run_id": args.run_id, "judge": f"{args.provider}/{model}", "score": overall,
              "criteria_ratio": ratio, "rubric": rubric, "verdict": parsed.get("verdict"),
              "summary": parsed.get("summary"), "criteria": parsed.get("criteria"),
              "self_preference_risk": self_preference}
    if args.json:
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        print(f"judge:   {args.provider}/{model} -> score {overall:.2f} "
              f"(criteria {ratio if ratio is not None else 'n/a'}, rubric {rubric:.2f}), "
              f"verdict {parsed.get('verdict')}")
        for c in parsed.get("criteria") or []:
            print(f"         {c.get('id')}: {'met' if c.get('met') else 'UNMET'} - {c.get('evidence')}")
        print(f"summary: {parsed.get('summary')}")
        if self_preference:
            print("warning: DeepSeek judged DeepSeek output; prefer a different family")
    return 0


# --------------------------------------------------------------------------- stats + trace


def _since(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    match = re.fullmatch(r"(\d+)([dh])", value)
    if not match:
        raise ToolError("--since takes e.g. 7d or 24h", 1, "usage")
    delta = dt.timedelta(days=int(match[1])) if match[2] == "d" else dt.timedelta(hours=int(match[1]))
    return dt.datetime.now(dt.timezone.utc) - delta


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))]


def summarize(records: list[dict[str, Any]], since: dt.datetime | None) -> dict[str, Any]:
    def keep(r: dict[str, Any]) -> bool:
        return since is None or dt.datetime.fromisoformat(r["start"]) >= since

    records = [r for r in records if keep(r)]
    runs = [r for r in records if r.get("name") == f"{TOOL}.run"
            and r["attributes"].get(f"{TOOL}.status") != "dry_run"]
    verdicts = [r for r in records if r.get("name") == f"{TOOL}.verdict"]
    judges = [r for r in records if r.get("name") == f"{TOOL}.judge" and r["status"] == "ok"]
    a = lambda r, k: r["attributes"].get(k)  # noqa: E731

    ok = [r for r in runs if r["status"] == "ok"]
    tasks: dict[str, int] = {}
    for r in runs:
        tasks[a(r, f"{TOOL}.task_id")] = tasks.get(a(r, f"{TOOL}.task_id"), 0) + 1
    inp = sum(a(r, "gen_ai.usage.input_tokens") or 0 for r in runs)
    hit = sum(a(r, "gen_ai.usage.cache_read.input_tokens") or 0 for r in runs)
    out = sum(a(r, "gen_ai.usage.output_tokens") or 0 for r in runs)
    cost = sum(a(r, f"{TOOL}.cost_usd") or 0 for r in runs)
    cost += sum(a(j, f"{TOOL}.cost_usd") or 0 for j in judges)
    latency = [round(r["duration_ms"] / 1000, 2) for r in ok]
    failures: dict[str, int] = {}
    for r in runs:
        if r["status"] != "ok":
            kind = a(r, "error.type") or "error"
            failures[kind] = failures.get(kind, 0) + 1

    latest_verdict: dict[str, dict[str, Any]] = {}
    for v in verdicts:
        latest_verdict[a(v, f"{TOOL}.run_id")] = v
    match_scores = [a(v, f"{TOOL}.match_score") for v in latest_verdict.values()]
    judge_by_run = {a(j, f"{TOOL}.run_id"): a(j, f"{TOOL}.judge.score") for j in judges}
    agreement = [abs(judge_by_run[rid] - a(v, f"{TOOL}.match_score"))
                 for rid, v in latest_verdict.items() if rid in judge_by_run]

    by_invoker: dict[str, dict[str, Any]] = {}
    run_invoker = {a(r, f"{TOOL}.run_id"): a(r, f"{TOOL}.invoker") or "unknown" for r in runs}
    for r in runs:
        entry = by_invoker.setdefault(run_invoker[a(r, f"{TOOL}.run_id")],
                                      {"runs": 0, "ok": 0, "match": []})
        entry["runs"] += 1
        entry["ok"] += r["status"] == "ok"
    for rid, v in latest_verdict.items():
        entry = by_invoker.setdefault(run_invoker.get(rid, "unknown"),
                                      {"runs": 0, "ok": 0, "match": []})
        entry["match"].append(a(v, f"{TOOL}.match_score"))
    by_model: dict[str, int] = {}
    for r in runs:
        model = a(r, "gen_ai.response.model") or a(r, "gen_ai.request.model") or "unknown"
        by_model[model] = by_model.get(model, 0) + 1

    mean = lambda xs: round(statistics.mean(xs), 3) if xs else None  # noqa: E731
    return {
        "runs": len(runs), "ok": len(ok), "failed": len(runs) - len(ok),
        "success_rate": round(len(ok) / len(runs), 3) if runs else None,
        "tasks": len(tasks), "avg_rounds_per_task": mean(list(tasks.values())),
        "tokens": {"input": inp, "cache_hit": hit, "output": out,
                   "cache_hit_ratio": round(hit / inp, 3) if inp else None},
        "cost_usd_estimate": round(cost, 6),
        "latency_s": {"p50": _percentile(latency, 0.5), "p95": _percentile(latency, 0.95)},
        "verdicts": {"count": len(match_scores), "avg_match": mean(match_scores),
                     "accepted": sum(1 for v in latest_verdict.values()
                                     if a(v, f"{TOOL}.accepted")),
                     "tests_pass": sum(1 for v in latest_verdict.values()
                                       if a(v, f"{TOOL}.tests") == "pass")},
        "judge": {"count": len(judges), "avg_score": mean([a(j, f"{TOOL}.judge.score")
                                                           for j in judges]),
                  "avg_abs_gap_vs_verdict": mean(agreement)},
        "by_invoker": {k: {"runs": v["runs"], "ok": v["ok"], "avg_match": mean(v["match"])}
                       for k, v in sorted(by_invoker.items())},
        "by_model": by_model, "failures": failures,
    }


def cmd_stats(args: argparse.Namespace) -> int:
    if args.global_:
        paths = [dsd_home() / "trace.jsonl"]
    else:
        paths = [repo_root() / REPO_DIR / "trace.jsonl"]
    s = summarize(read_records(paths), _since(args.since))
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    if not s["runs"]:
        print(f"no runs recorded in {', '.join(map(str, paths))}")
        return 0
    t, v, j = s["tokens"], s["verdicts"], s["judge"]
    print(f"runs:      {s['runs']} (ok {s['ok']}, failed {s['failed']}, success "
          f"{s['success_rate']:.0%}) across {s['tasks']} task(s), avg "
          f"{s['avg_rounds_per_task']} round(s)/task")
    print(f"tokens:    in {t['input']:,} (cache hit {t['cache_hit_ratio'] or 0:.0%}) · "
          f"out {t['output']:,} · cost ~${s['cost_usd_estimate']:.4f}")
    print(f"latency:   p50 {s['latency_s']['p50']}s · p95 {s['latency_s']['p95']}s")
    print(f"verdicts:  {v['count']} · avg match {v['avg_match']} · accepted {v['accepted']} · "
          f"tests pass {v['tests_pass']}")
    print(f"judge:     {j['count']} · avg score {j['avg_score']} · avg gap vs verdict "
          f"{j['avg_abs_gap_vs_verdict']}")
    for name, entry in s["by_invoker"].items():
        print(f"invoker:   {name}: {entry['runs']} runs, {entry['ok']} ok, avg match "
              f"{entry['avg_match']}")
    for model, count in s["by_model"].items():
        print(f"model:     {model}: {count} runs")
    for kind, count in s["failures"].items():
        print(f"failure:   {kind}: {count}")
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    records = read_records(trace_sinks(repo_root()))
    key = args.id
    trace_ids = {r["trace_id"] for r in records
                 if r.get("name") == f"{TOOL}.run"
                 and key in (r["attributes"].get(f"{TOOL}.run_id"),
                             r["attributes"].get(f"{TOOL}.task_id"))}
    if not trace_ids:
        raise ToolError(f"no run or task {key} in the trace", 1, "usage")
    spans = sorted((r for r in records if r["trace_id"] in trace_ids), key=lambda r: r["start"])
    if args.json:
        print(json.dumps(spans, indent=2))
        return 0
    # Depth-first tree order: parents before children even when they start in the same ms.
    ids = {r["span_id"] for r in spans}
    children: dict[str | None, list[dict[str, Any]]] = {}
    for r in spans:
        parent = r.get("parent_span_id") if r.get("parent_span_id") in ids else None
        children.setdefault(parent, []).append(r)
    ordered: list[tuple[int, dict[str, Any]]] = []

    def walk(parent: str | None, level: int) -> None:
        for child in children.get(parent, []):
            ordered.append((level, child))
            walk(child["span_id"], level + 1)

    walk(None, 0)
    for level, r in ordered:
        indent = "  " * level
        interesting = {k.split(".")[-1] if k.startswith(TOOL) else k: v
                       for k, v in r["attributes"].items()
                       if k.startswith(("gen_ai.usage", f"{TOOL}.match", f"{TOOL}.judge.score",
                                        f"{TOOL}.status", f"{TOOL}.round", f"{TOOL}.cost",
                                        f"{TOOL}.files_changed", "error.type"))}
        print(f"{r['start'][:19]} {indent}{r['name']} [{r['status']}] {r['duration_ms']}ms "
              f"{json.dumps(interesting) if interesting else ''}")
        if r.get("error"):
            print(f"{' ' * 20}{indent}error: {r['error'].splitlines()[0]}")
    return 0


# --------------------------------------------------------------------------- CLI


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="delegate.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="implement a spec with DeepSeek; get a checked diff")
    run.add_argument("--spec", required=True, help="markdown spec; '## Acceptance criteria' bullets are scored")
    run.add_argument("-f", "--file", action="append", default=[], dest="files",
                     help="context file DeepSeek may read and edit (repeatable)")
    run.add_argument("--task-id", help="group rounds of one task (default: a new id)")
    run.add_argument("--feedback", help="file with build/test errors or review notes from the last round")
    run.add_argument("--previous-diff", help="last round's diff, if it was NOT applied")
    run.add_argument("--invoker", choices=["claude", "openai", "gemini", "other"],
                     help="calling agent (default: auto-detect)")
    run.add_argument("--model", default=os.environ.get("DSD_MODEL", DEFAULT_MODEL))
    run.add_argument("--base-url", default=os.environ.get("DSD_BASE_URL", DEFAULT_BASE_URL))
    run.add_argument("--extra-body", type=json.loads, default=None,
                     help="JSON merged into the API request body (e.g. thinking options)")
    run.add_argument("--max-tokens", type=int, default=16384)
    run.add_argument("--max-context-bytes", type=int, default=400_000)
    run.add_argument("--max-rounds", type=int, default=3)
    run.add_argument("--timeout", type=float, default=300.0)
    run.add_argument("--apply", action="store_true", help="apply the diff after it passes the check")
    run.add_argument("--dry-run", action="store_true", help="build the prompt only; no API call")
    run.add_argument("--json", action="store_true", help="print one JSON result for the calling agent")

    verdict = sub.add_parser("verdict", help="record the calling agent's review of a run")
    verdict.add_argument("run_id")
    verdict.add_argument("--match", type=float, help="0-1: how well the result met the spec")
    verdict.add_argument("--met", help="comma-separated criterion ids that were met, e.g. AC1,AC3")
    verdict.add_argument("--unmet", help="comma-separated criterion ids that were not met")
    verdict.add_argument("--tests", choices=["pass", "fail", "skipped"], default="skipped")
    verdict.add_argument("--accepted", choices=["yes", "no"], required=True)
    verdict.add_argument("--reviewer", help="who reviewed (default: detected invoker)")
    verdict.add_argument("--notes", help="short review notes (max 1000 chars)")

    judge = sub.add_parser("judge", help="LLM-as-judge score for a run")
    judge.add_argument("run_id")
    judge.add_argument("--provider", choices=sorted(JUDGE_PROVIDERS), default="anthropic")
    judge.add_argument("--model", help="judge model id (required for openai and gemini)")
    judge.add_argument("--base-url")
    judge.add_argument("--tests-log", help="build/test output to show the judge")
    judge.add_argument("--max-tokens", type=int, default=4096)
    judge.add_argument("--timeout", type=float, default=180.0)
    judge.add_argument("--json", action="store_true")

    stats = sub.add_parser("stats", help="usage, cost, success and match summary")
    stats.add_argument("--global", dest="global_", action="store_true",
                       help="all repos ($DSD_HOME/trace.jsonl) instead of this repo")
    stats.add_argument("--since", help="only records newer than e.g. 7d or 24h")
    stats.add_argument("--json", action="store_true")

    trace = sub.add_parser("trace", help="show spans for a run id or task id")
    trace.add_argument("id")
    trace.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def run(argv: list[str] | None = None, *, api: ApiFn = call_openai_compatible,
        judge_api: ApiFn | None = None) -> int:
    args = parse_args(argv)
    if args.command == "run":
        return cmd_run(args, api)
    if args.command == "verdict":
        return cmd_verdict(args)
    if args.command == "judge":
        return cmd_judge(args, judge_api)
    if args.command == "stats":
        return cmd_stats(args)
    return cmd_trace(args)


def main() -> int:
    try:
        return run()
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
