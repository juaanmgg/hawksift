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
firewall. It needs PyPI to install the package; HawkSift's own connections go to
a local proxy that writes them down and lets nothing out. It is ready when
the output says `Monitoring log file`, and it waits for that by itself.

## What it proves

| Function | How a user gets there | What shows that it works |
| --- | --- | --- |
| Detect and block | `hawksift --log FILE --auto-block` | One `prepend deny from IP` call and one row with `active = 1` |
| Not blocking the wrong IP | `--whitelist FILE`; an IP written in a user name | No call and no row for that IP; with `--auto-block`, it does not start if the file is missing or wrong |
| Watch without blocking | No option, or `--dry-run` | `Simulated action` in the output with the IP and the reason, no calls and no rows |
| Nothing leaves the machine | No option; `--geoip` to allow it | `connections.txt` is empty without it; with it, ipwhois.app only after the block |
| Undo | The block expires, with HawkSift running or stopped | 24 h of ban; then one `delete deny from IP` call and `active = 0` |
| Measure | `hawksift evaluate` | No figure worse than `bench/baseline.json` |

It also checks the installed version, that a block which `ufw` refuses or that is cut halfway
is undone, that SIGTERM ends with code 0 and that no unexpected traceback is printed.

## Evidence

The last line gives the directory (`--out DIR` chooses a new one): `hawksift.log` is what it
printed, `ufw-calls.txt` has each call to the firewall, `connections.txt` each connection, and `threats.db` and `auth.log` are
the database and the log. `dry-run/` and
`no-option/` have the same for those modes. Read them; do not stop at the PASS lines. In the PR write only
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
