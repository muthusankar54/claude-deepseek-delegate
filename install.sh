#!/usr/bin/env bash
# Install the deepseek-delegate skill for Claude Code, Gemini CLI and OpenAI Codex.
#   ./install.sh                     link the skill folder (safe to rerun)
#   ./install.sh --with-instructions also add a short section to ~/.codex/AGENTS.md and
#                                    ~/.gemini/GEMINI.md (between markers, idempotent,
#                                    previous file kept as <file>.bak)
#   ./install.sh --uninstall         remove links that point here and the marked sections
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/skill/deepseek-delegate"
MODE="${1:-}"
case "$MODE" in
  ""|--with-instructions|--uninstall) ;;
  -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option: $MODE (use --with-instructions, --uninstall or --help)" >&2; exit 1 ;;
esac

# Link only into tools that are installed (their home folder exists).
TARGETS=()
[ -d "$HOME/.claude" ] && TARGETS+=("$HOME/.claude/skills")
{ [ -d "$HOME/.gemini" ] || [ -d "$HOME/.agents" ]; } && TARGETS+=("$HOME/.agents/skills")
[ -d "$HOME/.codex" ] && TARGETS+=("$HOME/.codex/skills")

edit_section() {  # $1 file, $2 snippet to append ("" = only remove). Atomic, keeps .bak.
  python3 - "$1" "$2" <<'PY'
import os, re, shutil, sys
path, snippet = sys.argv[1], sys.argv[2]
if not os.path.isfile(path) and not snippet:
    sys.exit(0)
try:
    text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
except UnicodeDecodeError:
    print(f"skip {path}: not UTF-8 text"); sys.exit(0)
new = re.sub(r"\n*<!-- deepseek-delegate:start -->.*?<!-- deepseek-delegate:end -->\n*",
             "\n", text, flags=re.S).rstrip("\n")
if snippet:
    new = (new + "\n\n" if new else "") + open(snippet, encoding="utf-8").read().rstrip("\n")
new += "\n" if new else ""
if new == text:
    sys.exit(0)
if os.path.isfile(path):
    shutil.copy2(path, path + ".bak")
tmp = path + ".dsd-tmp"
open(tmp, "w", encoding="utf-8").write(new)
os.replace(tmp, path)
print(f"updated {path}" + (f" (backup {path}.bak)" if text else ""))
PY
}

for dir in "${TARGETS[@]}"; do
  link="$dir/deepseek-delegate"
  if [ "$MODE" = "--uninstall" ]; then
    if [ -L "$link" ] && [ "$(readlink "$link")" = "$SRC" ]; then rm "$link"; echo "removed $link"
    elif [ -e "$link" ] || [ -L "$link" ]; then echo "skip $link: not a link to $SRC"; fi
    continue
  fi
  mkdir -p "$dir"
  if [ -L "$link" ]; then
    current="$(readlink "$link")"
    if [ "$current" = "$SRC" ]; then echo "ok   $link"; continue; fi
    echo "skip $link: already links to $current (remove it first to switch)"; continue
  fi
  if [ -e "$link" ]; then echo "skip $link: exists and is not a link (move it away first)"; continue; fi
  ln -s "$SRC" "$link" && echo "linked $link -> $SRC"
done

for pair in "$HOME/.codex/AGENTS.md:AGENTS.md" "$HOME/.gemini/GEMINI.md:GEMINI.md"; do
  file="${pair%%:*}"; snippet="$HERE/adapters/${pair##*:}"
  if [ "$MODE" = "--uninstall" ]; then edit_section "$file" ""; continue; fi
  if [ "$MODE" = "--with-instructions" ] && [ -d "$(dirname "$file")" ]; then
    edit_section "$file" "$snippet"
  fi
done

[ "$MODE" = "--uninstall" ] && exit 0
mkdir -p "$HOME/.deepseek-delegate"
[ ${#TARGETS[@]} -eq 0 ] && echo "note: no Claude Code, Gemini CLI or Codex home folder found; nothing linked."
[ -z "${DEEPSEEK_API_KEY:-}" ] && echo "note: DEEPSEEK_API_KEY is not set in this shell; add it to ~/.zshrc (never commit it)."
echo "done. In a git repo, try: python3 $SRC/scripts/delegate.py run --spec <spec.md> -f <file> --dry-run"
