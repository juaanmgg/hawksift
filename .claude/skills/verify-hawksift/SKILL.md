---
name: verify-hawksift
description: Use HawkSift for real, like a user would (install it, attack a log, look at the ufw calls and the database), to prove that a change of behavior works. Use it before every PR that changes what HawkSift detects, blocks, stores or prints.
---

# Verify HawkSift by using it

Tests check the parts; this checks the product. It takes about a minute and a half, needs Linux or
macOS and works in a cloud session.

## Start

```bash
uv sync --locked --extra dev && . .venv/bin/activate   # once; only check.py needs it
python scripts/check.py    # lint, types, tests, benchmark and audit: the same as CI
python scripts/verify.py   # installs the package in a new environment and uses it
```

`verify.py` gives HawkSift a PATH with nothing but a fake `ufw`, so it never touches the real
firewall. It needs PyPI to install the package. It is ready when
the output says `Monitoring log file`, and it waits for that by itself.

## What it proves

| Function | How a user gets there | What shows that it works |
| --- | --- | --- |
| Detect and block | `hawksift --log FILE --auto-block` | One `prepend deny from IP` call and one row with `active = 1` |
| Not blocking the wrong IP | `--whitelist FILE`; an IP written in a user name | No call and no row for that IP |
| Try without blocking | `--dry-run` | `Simulated action` in the output, no calls and no rows |
| Undo | The block expires, with HawkSift running or stopped | One `delete deny from IP` call and `active = 0` |
| Measure | `hawksift evaluate` | Recall 1.0 with the heuristic engine |

It also checks the installed version, that a failing `ufw` leaves no active row, that SIGTERM
ends with code 0 and that no unexpected traceback is printed.

## Evidence

The last line gives the directory (`--out DIR` chooses a new one): `hawksift.log` is what it
printed, `ufw-calls.txt` has each call to the firewall, and `threats.db` and `auth.log` are
the database and the log. `dry-run/` has the same for that mode. Read them; do not stop at the PASS lines. In the PR write only
"verify: N of N passed", or what failed and why.

## A new behavior

Prove it here too: add its case to `scripts/verify.py` in the same PR, and see it fail
without the change. For something that is only tried once, start `hawksift` by hand with the
same `PATH`.

## Cleanup

The script stops what it started and deletes the environment it installed. The evidence stays
in the temporary directory: delete it when the PR is merged.

## What it does not prove

The fake `ufw` accepts anything. Real UFW rules, Windows (`netsh`), the systemd journal and
the LLMs are not covered: for UFW use the skill `e2e-vm-test`.
