# RISKFORGE — Engineering Guardrails

## Frontend work

Before every frontend implementation task, read `UI_STANDARDS.md` completely.
Follow all rules in that file for VANTAGE, Compromise Detection and Risk Triage.
`UI_STANDARDS.md` defines the visual design, typography, layout, accessibility and restriction rules.
When this file and `UI_STANDARDS.md` conflict on a UI detail, `UI_STANDARDS.md` wins.

## Project scope

RISKFORGE is a Flask web application with three engines:

- VANTAGE: the vulnerability intelligence engine in `engine_vantage/`.
- Compromise Detection: the host and network discovery components.
- Risk Triage: risk scoring and findings output.

Do not start a new frontend, install packages, or change the stack unless the user asks.

## Code and change guardrails

- Do only what the user asked. Make the smallest change that meets the request.
- Edit existing files before you create new files.
- Do not change unrelated backend, engine, configuration or test files.
- Do not modify existing tests to hide a failure. Fix the cause.
- Do not remove existing behavior or features unless the user asks.
- Keep changes consistent with the current code style and structure.
- Do not commit, push, deploy or reset unless the user asks.
- Do not write secrets, API keys or credentials into the repository.

## Checks

- Run the smallest check that covers your change: one compile, typecheck, build or focused test.
- Report what you checked, what failed, and what you could not check.
- Do not claim a behavior works unless you saw it happen.

## Instruction files

- `AGENTS.md`: these engineering guardrails.
- `UI_STANDARDS.md`: visual design and UI/UX standards. Read it before any frontend work.
