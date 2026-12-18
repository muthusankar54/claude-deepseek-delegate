<!-- deepseek-delegate:start -->
## DeepSeek delegate (implementation only)

For clear, contained implementation tasks (1-5 files, testable acceptance criteria), you
may hand the coding to DeepSeek to save cost. You remain the lead: you write the spec,
review the diff, run the tests and record a verdict.

Follow `~/.agents/skills/deepseek-delegate/SKILL.md` exactly. Run the script as:

    python3 ~/.agents/skills/deepseek-delegate/scripts/delegate.py run --spec <spec.md> -f <file> --task-id <slug> --invoker openai --json

Always finish with `delegate.py verdict <run_id> ...`. Your sandbox must allow network
access to api.deepseek.com and pass DEEPSEEK_API_KEY through to commands.
<!-- deepseek-delegate:end -->
