# Spec template

Copy this, fill it in, save it as a file, and pass it with `--spec`. The bullets under
**Acceptance criteria** become `AC1`, `AC2`, ... DeepSeek is told it will be scored on each,
and `verdict --met/--unmet` and `judge` score against the same ids.

```markdown
# <one-line goal>

## Context
- Where this lives and why (2-4 lines). Name the files passed with -f.

## Change
- Exact functions, classes or endpoints to add or modify, with signatures.
- Behaviour, inputs, outputs, error handling.

## Constraints
- Do not touch <files/functions>. Keep <API> unchanged. Follow <pattern> in <file>.

## Acceptance criteria
- <observable, testable statement 1>
- <observable, testable statement 2>
- Tests in <test file> cover <cases> and pass.
```

Good criteria are checkable from the diff and the test run alone: "returns `No more
reminders today` when next hour > endHour", not "works well".

Send only the files DeepSeek must read or edit (usually 1-5). Every file it edits must be
passed with `-f`; new files need not be.
