## What changes and why

<!-- Two or three sentences. Link the thread, plan or decision if there is one. -->

## How it was tested

- [ ] `python scripts/check.py`
- [ ] `python scripts/verify.py`, if behavior changes: N of N passed
- [ ] E2E in a VM (`scripts/e2e_vm.sh`), if it touches the firewall, CLI or packaging

## Impact on detection

<!-- Does it change what is detected, what is sent to the LLM or what is blocked? If there
are benchmark figures, only aggregates (before → after). If not applicable, "None". -->

## Checklist

- [ ] `CHANGELOG.md` entry if anything visible changes (incompatible ones under "⚠️ Breaking changes")
- [ ] `CLAUDE.md`, a skill or `docs/decisions.md` updated if something was learned or decided
- [ ] No secrets, keys or real non-anonymized logs in the diff
