# CLAUDE.md — HawkSift

AI analyst for Internet-facing servers: it reads logs (auth/access), groups what looks
suspicious, classifies it with an LLM (Groq today; local with Ollama on the roadmap) and a
heuristic fallback, and can block IPs (UFW / netsh) with automatic rollback. Product
direction: work **on top of** fail2ban and CrowdSec, not compete with them (see
`docs/decisions.md`). Python package in `src/hawksift`, single entry point the `hawksift`
command (`python -m hawksift.cli`). Up to 0.3.0 it was called `ai_soc` / AI SOC Log
Analyzer. The architecture is in `ARCHITECTURE.md`; read it before touching several layers.

Engineering rules (layers, security, style), shared with other assistants:
@.github/copilot-instructions.md

## Language

- Everything in the repo is written in English: code, comments, docstrings, CLI and log
  messages, tests, docs, CHANGELOG, commits, PRs, the data contract and the LLM prompt.
- The only Spanish left on purpose: the 0.3 severity aliases (`Baja`/`Media`/`Alta`/
  `Crítica`, removed in 0.5) and the legacy database migration in
  `adapters/database.py`.
- Talk to Juan in Spanish.

## Non-negotiable principles

- The user's logs may never leave their machine: anything that sends data out (remote LLM,
  GeoIP) is optional and sanitized first.
- The AI never blocks on its own: blocking is opt-in and governed by thresholds the user
  controls (`--min-severity`, whitelist).
- Every decision comes with an explanation and evidence; the Groq key (`GROQ_API_KEY` or
  `--groq-key`) never appears in logs.

## Commands

```bash
uv sync --locked --extra dev   # development environment, same versions as CI
pip install -e ".[dev]"        # the same without uv, with the latest versions
uv lock                        # after changing version or dependencies in pyproject.toml
python scripts/check.py        # everything CI checks: lint, format, types, tests, benchmark, audit
python scripts/check.py tests  # only one of them (tests fail below 90 % coverage)
python scripts/verify.py       # uses the installed product with a fake ufw (skill verify-hawksift)
scripts/e2e_vm.sh              # real E2E in a Multipass VM; only on Juan's Mac (skill e2e-vm-test)
pwsh scripts/e2e_wsl.ps1       # the same E2E on Windows, in the disposable WSL2 distro hawksift-e2e
```

On Juan's Windows PC (main machine since 2026-12-08) Python is not on the PATH: use
`.\.venv\Scripts\python.exe scripts\check.py`.

Do not lower the coverage threshold or add `# type: ignore` or `noqa` to get by. If you
change the CLI, Dockerfile or packaging, CI also builds the image and checks that `--help`
shows `--db` and `--min-severity`.

## Tests

- Every new behavior or fixed bug comes with its test; for a bug, first the test that
  reproduces it.
- Tests do not call ufw, netsh, Groq or the real network: use test doubles/monkeypatch as
  in `tests/test_llm.py`, `test_rollback.py` or `test_monitor.py`.
- `tests/test_repo_hygiene.py` watches `.gitignore` and the real CI badge in the README:
  if you change those files, run it.

## How to work

- One task = one branch = one PR. Branches `feat/`, `fix/`, `test/`, `docs/`, `ci/` (or
  the one the session assigns); never commit directly to `main`.
- Large task or one with a product decision (new flag, change of default behavior, new
  integration): first a short plan with options and a recommendation. Small task (bug,
  text, test): go straight ahead.
- Small commits, Conventional Commits in English
  (`fix: analyze the window also when no new lines arrive`).
- The repo email is already configured locally (GitHub noreply): do not change
  `user.name` or `user.email`.
- You may push the branch and open the PR against `main` with the template, but **do not
  merge**: Juan does the merges, always with "Create a merge commit". No force-push to
  shared branches.
- Every user-visible change goes into `CHANGELOG.md` (Keep a Changelog, in English).
  Breaking ones go under "⚠️ Breaking changes", with migration instructions.

## Working on Juan's Mac (Remote Control)

- Installing or downloading software (brew, LLM models) needs Juan's written "yes" in the
  thread; a choice on a card is not enough for the Mac's permissions. Ask for it that way
  from the start.
- The Mac has 8 GB of RAM: an 8B local model does not load in LM Studio; use 3–4B.

## Definition of done

A task is done when:

1. `python scripts/check.py` passes locally (CI runs it on 3.10–3.12) and, if behavior
   changes, so does the skill `verify-hawksift`.
2. `CHANGELOG.md` is updated if anything visible changes.
3. The PR is open with the template filled in.
4. If you learned something or Juan corrected you, it is written down: in this file, in a
   skill or in `docs/decisions.md`. If Claude has to be told something twice, a line is
   missing from some file.

## Where the details are

- Decisions already made and why: `docs/decisions.md`. **Do not reopen them without
  asking.**
- Publishing a release: skill `prepare-release` (`.claude/skills/`).
- Using the product to verify a change: skill `verify-hawksift`.
- E2E test in a VM: skill `e2e-vm-test`.

## Known risks

- A signal between `block_ip` and `record_threat` can leave a UFW rule with no row in
  the DB. Low priority; possible reconciliation at startup. Do not fix it in passing: flag
  it.

## Final report

End every task with a short report: branch and commits; what changed and why; the
verification commands run and their result; and doubts, risks or decisions Juan should
review.
