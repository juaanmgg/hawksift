<div align="center">

# HawkSift

</div>

<div align="center">

![Python Version](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)
[![CI](https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml/badge.svg)](https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml)
![Architecture](https://img.shields.io/badge/architecture-sequential%20pipeline-orange?style=for-the-badge)

</div>

Log analyzer for a SOC that detects suspicious patterns, asks an LLM to classify threats and runs firewall responses with automatic TTL-based rollback.

## Quickstart

> For now, install HawkSift only from this repository, as shown below.

Try it without a server: generate a day of synthetic attacks and see what HawkSift would
have blocked (nothing leaves your machine):

```bash
pipx run --spec https://github.com/juaanmgg/hawksift/archive/refs/heads/main.zip hawksift evaluate --seed 42
```

Protect a Linux server (Debian, Ubuntu, RHEL...) as a systemd service. It starts in
simulation mode: it reports and records, but does not touch the firewall until you add
`--auto-block`:

```bash
sudo apt install python3-venv            # Debian/Ubuntu, if missing
sudo python3 -m venv /opt/hawksift
sudo /opt/hawksift/bin/pip install https://github.com/juaanmgg/hawksift/archive/refs/heads/main.zip
sudo /opt/hawksift/bin/hawksift --journal --journal-unit ssh --dry-run   # Ctrl+C to stop

sudo curl -fsSLo /etc/systemd/system/hawksift.service \
  https://raw.githubusercontent.com/juaanmgg/hawksift/main/packaging/systemd/hawksift.service
sudo mkdir -p /etc/hawksift && echo "203.0.113.10  # my office IP" | sudo tee /etc/hawksift/whitelist.txt
sudo systemctl daemon-reload
sudo systemctl enable --now hawksift
journalctl -u hawksift -f                # what it detects, and why
```

The unit ([packaging/systemd/hawksift.service](packaging/systemd/hawksift.service)) reads
the `ssh` unit of the journal (`sshd` on RHEL, Fedora and Arch), keeps its database in
`/var/lib/hawksift` and its whitelist in `/etc/hawksift`. Edit `ExecStart` to add
`--auto-block`, a `--min-severity` or an LLM (`--llm ollama:phi4-mini`), then
`sudo systemctl daemon-reload && sudo systemctl restart hawksift`. Put your own IPs in the
whitelist before enabling `--auto-block`.

---

## Architecture

The project uses an explicit sequential pipeline, not a multi-agent architecture:

```mermaid
flowchart LR
    A[Log file] --> B[Collect and group by IP]
    B --> C[Filter by threshold]
    C --> D[Classify<br/>heuristic engine or LLM]
    D --> E[Check whitelist]
    E --> F[Block IP]
    F --> G[(SQLite)]
    G --> H[Rollback when TTL expires]
```

Keeping collection, analysis and execution separate makes the flow easy to test without adding autonomous agents or an unnecessary orchestration layer.

---

## Features

- Monitoring of sshd logs (syslog or journal), Apache and Nginx access logs (including
  403/404) and Apache error logs, with IPv4 and IPv6 (IPv4 only in Apache error logs). Lines
  in any other format are not used, because the IP in them cannot be trusted: access logs
  must start with the client's address, and sshd must log to syslog or the journal itself
  (its default, without `-e` or `-E`; HawkSift cannot notice `-e` when systemd sends that
  output to the journal).
- Classification with a local heuristic engine by default, or with an LLM of your choice
  (Ollama, LM Studio, Groq, OpenRouter or any OpenAI-compatible server) with structured
  output.
- Blocking with `netsh` on Windows or `ufw` on Linux.
- Whitelist to avoid accidental blocks.
- Threat and expiry persistence in SQLite.
- Rollback thread that removes expired blocks automatically.
- Detection of slow brute force and of campaigns distributed across many IPs, with a long
  window in addition to the short one.
- Can be deployed on an Azure virtual machine as a honeypot.

> **Demo:** SQLite database after a honeypot deployment on Azure capturing real attacks.
>
> ![Real attacks captured on Azure](threat_intel_screenshot.png)

---

## Requirements

- Python 3.10 or later.
- Nothing else to start: by default HawkSift uses its heuristic engine, with no LLM, no
  key and no network. Optionally, an LLM: a local OpenAI-compatible server such as
  [Ollama](https://ollama.com) or LM Studio, or a remote provider such as Groq (see
  [Choosing the LLM](#choosing-the-llm)).
- Enough permissions to modify the firewall.

---

## Local installation

```bash
git clone https://github.com/juaanmgg/hawksift.git
cd hawksift
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

Only if you use Groq (`--llm groq`), set its key:

```bash
export GROQ_API_KEY="YOUR_API_KEY"
# PowerShell:
# $env:GROQ_API_KEY = "YOUR_API_KEY"
```

Add the protected IPs or CIDR ranges to `whitelist.txt`, one per line (for example
`192.168.1.1` or `10.0.0.0/8`). Save the file as UTF-8. Empty lines and `#` comments
are ignored. With `--auto-block`, HawkSift does not start if the file is missing or has an
invalid line, so that a mistake in it never ends in a block; without it, an invalid line only
produces a warning. `127.0.0.0/8` and `::1` are always included. Whitelisted IPs
are dropped before asking the LLM, so they don't use up quota, and the analyzer checks
them again before acting.

---

## Usage

```bash
python -m hawksift.cli \
  --log /var/log/auth.log \
  --threshold 3 \
  --window-seconds 60 \
  --ban-time 12 \
  --whitelist whitelist.txt
```

On systems without `/var/log/auth.log` (Debian 12 and later, among others) SSH failures
only reach the systemd journal. Follow it with `--journal` instead of `--log`; the user
needs to read the journal (root or the `systemd-journal` group):

```bash
python -m hawksift.cli --journal --journal-unit ssh   # the unit is sshd on RHEL/Fedora
```

For safety, the program runs in simulation mode by default. To allow firewall changes you
must explicitly add `--auto-block`:

```bash
python -m hawksift.cli --log /var/log/auth.log --auto-block
```

`--dry-run` forces simulation and skips both the firewall and geolocation lookups.

> **Note on UFW:** blocks are created with `ufw prepend deny from <IP> to any`, so they sit
> ahead of earlier `allow` rules (for example `allow 22/tcp`), which would otherwise take
> precedence and cancel the block. `prepend` works with IPv4 and IPv6 and requires UFW 0.36
> or later. Rollback uses `ufw delete deny from <IP> to any`, which removes that same rule.

Arguments:

- `--log`: path of the log file to monitor.
- `--journal`: follow the systemd journal with `journalctl` instead of a file (mutually
  exclusive with `--log`).
- `--journal-unit`: with `--journal`, only read this systemd unit; repeatable.
- `--threshold`: minimum number of events per IP before analyzing it (default: `3`). An
  event is a login attempt or a suspicious web request, not a log line. When an IP has
  fewer than twice that many attempts, all for the same user, HawkSift waits 30 s after the
  last one: if the login succeeds, up to 5 wrong passwords are forgiven.
- `--window-seconds`: time window in which events are counted (default: `60`).
- `--cooldown-seconds`: how long an IP already sent to the analyzer is not sent again,
  useful in simulation mode or with `--dry-run` (default: same as `--window-seconds`).
  IPs with an active block in the database are not resent either.
- `--long-window-hours`: hours remembered by the slow and distributed attack correlation
  (default: `6`).
- `--slow-threshold`: SSH authentication failures from one IP within that window to treat
  it as a slow attack (default: `10`).
- `--campaign-min-ips`: distinct IPs failing against the same SSH user within that window
  to treat them as a distributed campaign (default: `10`).
- `--ban-time`: block duration in hours (default: `24`).
- `--geoip`: records the country of each blocked IP (default: off, the country is `Unknown`).
  It sends the IP to [ipwhois.app](https://ipwhois.app), a third party, once it is blocked.
- `--whitelist`: file of exempt IPs (default: `whitelist.txt`). It must exist if you give it
  or use `--auto-block`.
- `--db`: path of the SQLite database (default: `threat_intel.db`).
- `--llm`: analyzer, as `provider[:model]` (default: `heuristic`). See
  [Choosing the LLM](#choosing-the-llm).
- `--groq-key`: Groq key; if not given, `GROQ_API_KEY` is used. Only needed with
  `--llm groq`.
- `--llm-url`, `--llm-key`, `--llm-timeout`: base URL, key (or `LLM_API_KEY`) and timeout
  in seconds for OpenAI-compatible providers.
- `--min-severity`: minimum severity to block: `Low`, `Medium`, `High` or `Critical`
  (default: `Medium`). Threats below it are recorded as ignored. The Spanish values used
  up to 0.3 (`Baja`, `Media`, `Alta`, `Crítica`) still work, with a warning, until 0.5.
- `--auto-block`: allows real blocks; off by default.
- `--dry-run`: shows the actions without running them.
- `--json-logs`: emits records as structured JSON.

### Slow and distributed attacks

The `--window-seconds` window does not see an IP that tries one password every few
minutes, nor forty IPs that try one or two each. For that, HawkSift also keeps a long,
in-memory count of SSH authentication failures:

- **Slow attack:** an IP with `--slow-threshold` or more failures in `--long-window-hours`.
- **Distributed campaign:** a user that `--campaign-min-ips` or more distinct IPs fail
  against; all of them go to the analyzer. IPs that logged in successfully within that
  window (an administrator who mistypes once) don't count, nor do those that started
  failing less than `--window-seconds` ago.

Those IPs go through the same filters (whitelist, active block, `--min-severity`) and are
only blocked with `--auto-block`. Along with their lines, the LLM receives a HawkSift note
made only of counts ("14 failures in 5.8 h", "23 distinct IPs"), never with text the
attacker controls. An IP is not proposed again until the long window has passed. If
HawkSift restarts, the counts start from zero.

The entry point is the `hawksift` command (equivalent to `python -m hawksift.cli`). Up to
0.3.0 the package was called `ai_soc`. Since version 0.2.0 `soc_agent.py` no longer exists
(see the [CHANGELOG](CHANGELOG.md)).

### Choosing the LLM

`--llm provider[:model]` chooses who classifies the evidence. If the LLM fails, the
heuristic engine decides, as always.

| `--llm` | What it uses | Do logs leave the machine? |
| --- | --- | --- |
| `heuristic` (default) | Only the heuristic engine, no LLM | No |
| `groq` or `groq:<model>` | Groq; default model `openai/gpt-oss-20b` | Yes, sanitized |
| `ollama:<model>` | Ollama at `http://localhost:11434/v1` | No |
| `lmstudio:<model>` | LM Studio at `http://localhost:1234/v1` | No |
| `openrouter:<model>` | OpenRouter (`OPENROUTER_API_KEY` or `--llm-key`) | Yes, sanitized |
| `custom:<model>` | Any OpenAI-compatible server at `--llm-url` (vLLM, llama.cpp…) | Depends on the URL |

```bash
ollama pull qwen3:8b
python -m hawksift.cli --log /var/log/auth.log --llm ollama:qwen3:8b
```

You don't need a powerful machine. Tiers by hardware, with the
[benchmark](#evaluating-detection) figures (seed 42):

| Tier | `--llm` | Memory (RAM or VRAM) | Precision | Recall | False positives |
| --- | --- | --- | --- | --- | --- |
| No LLM | `heuristic` | None | 97.9 % | 100 % | 1 |
| Minimum | `ollama:phi4-mini` | ~3 GB, works without a GPU | 95.8 % | 100 % | 2 |
| Recommended | `ollama:qwen3:8b` | ~6 GB, better with a GPU | 95.8 % | 100 % | 2 |

With `phi4-mini` on CPU (i7-13700H, no GPU) each answer takes about 7 s; on a VPS with
2 vCPUs it will be quite a bit slower, but the analysis does not block monitoring.
The LLM figures were measured before HawkSift counted attempts instead of lines.
`qwen3:8b` reasons before answering and takes about 15 s per call even on an RTX 4070.

Every provider, Groq included, uses the same adapter: `POST /chat/completions` with a JSON
schema `response_format`, and the response is validated with Pydantic. If the URL is not on
this machine, the log warns that the evidence will be sent to it.

---

## Docker

Build the image:

```bash
docker build -t hawksift .
```

The image installs the package with the versions in `uv.lock` and its entry point is
`python -m hawksift.cli`, so `docker run` arguments go straight to the CLI.

Prepare the whitelist and a data directory. Mount a **directory**, not the database file,
because SQLite in WAL mode creates the `-wal` and `-shm` files next to it, and those must
persist too:

```bash
cp whitelist.example.txt whitelist.txt   # edit it with your IPs and ranges
mkdir -p data
```

Run the analyzer (with `--llm groq`, also pass `-e GROQ_API_KEY=...`; never bake the key
into the image):

```bash
docker run --cap-drop=ALL --cap-add=NET_ADMIN --network host \
  -v /var/log/auth.log:/app/auth.log:ro \
  -v "$(pwd)/whitelist.txt:/app/whitelist.txt:ro" \
  -v "$(pwd)/data:/app/data" \
  hawksift --log /app/auth.log --whitelist /app/whitelist.txt --db /app/data/threat_intel.db
```

Check the image with `docker run --rm hawksift --help`.

---

## Development and testing

```bash
python scripts/check.py    # lint, types, tests, benchmark and dependency audit, like the CI
python scripts/verify.py   # Linux and macOS: uses the installed package with a fake ufw
```

The CI installs the exact versions in `uv.lock`. To use the same ones, install
[uv](https://docs.astral.sh/uv/) and run `uv sync --locked --extra dev` instead of
`pip install -e ".[dev]"`.

The suite requires at least 90% coverage. The tests mock the LLM, geolocation and the
firewall commands; they need neither an API key nor changes to the real firewall.

The modular architecture and the data contracts are described in
[ARCHITECTURE.md](ARCHITECTURE.md).

The modular CLI supports structured logging:

```bash
python -m hawksift.cli --log /var/log/auth.log --json-logs --dry-run
```

## Benchmark

`generate` creates labeled synthetic logs to measure detection without touching a real
server. The same seed produces the same files:

```bash
python -m hawksift.cli generate --out bench-data --seed 42 --hours 6
```

It writes `auth.log`, `access.log`, `labels.jsonl` (one line per IP: scenario, whether it
is malicious and the expected type) and `meta.json`. Scenarios: normal SSH and web traffic,
a user who gets the password wrong a few times before logging in, a visitor with broken
links, fast and slow brute force, distributed attack and web scanning.

### Evaluating detection

`evaluate` replays a dataset through the same pipeline as monitoring, with a simulated
clock and without touching the firewall or the network, and compares what would have been
blocked with the labels:

```bash
python -m hawksift.cli evaluate --seed 42                 # generates the dataset in memory
python -m hawksift.cli evaluate --dataset bench-data      # or uses one written with generate
python -m hawksift.cli evaluate --llm groq                # evaluates the LLM (needs GROQ_API_KEY)
python -m hawksift.cli evaluate --llm heuristic --llm ollama:qwen3.5:9b --llm groq
```

With several `--llm` they are all evaluated on the same dataset and a comparison table is
added. The failures column counts the cycles in which the LLM did not answer properly and
the heuristic engine decided: if it is not zero, those figures are not the LLM's alone.

Figures with the heuristic engine (seed 42, 6 h, 80 IPs of which 46 are malicious), before
and after 0.4, which adds the long-window correlation and counts login attempts instead of
lines:

| Scenario | Type | IPs | Flagged in 0.3 | Flagged in 0.4 |
| --- | --- | --- | --- | --- |
| Fast brute force | malicious | 2 | 2 | 2 |
| Web scan | malicious | 2 | 2 | 2 |
| Slow brute force | malicious | 2 | 0 | 2 |
| Distributed attack | malicious | 40 | 0 | 40 |
| User who mistypes the password | legitimate | 2 | 2 | 0 |
| Visitor with broken links | legitimate | 1 | 1 | 1 |
| Normal SSH and web | legitimate | 31 | 0 | 0 |

Recall goes from 9 % to 100 % and precision from 57 % to 98 %. The false positive left is a
visitor who follows several broken links. With seeds 1, 7, 99 and 123, recall is also 100 %
and precision is between 95.8 % and 97.9 %, with one or two false positives, all web visitors.

With a local LLM on the same dataset:

| Analyzer | Precision | Recall | F1 | False positives | LLM calls | Failures |
| --- | --- | --- | --- | --- | --- | --- |
| `heuristic` (0.3) | 57.1 % | 8.7 % | 15.1 % | 3 | 0 | 0 |
| `lmstudio:qwen3-4b-instruct-2507-mlx` (0.3, MacBook Air 8 GB) | 100 % | 8.7 % | 16.0 % | 0 | 11 | 0 |
| `heuristic` (0.4) | 97.9 % | 100 % | 98.9 % | 1 | 0 | 0 |
| `ollama:qwen3:4b-instruct` (0.4, RTX 4070) | 95.5 % | 91.3 % | 93.3 % | 2 | 31 | 6 |
| `ollama:qwen3:8b` (0.4, RTX 4070, Spanish prompt) | 97.9 % | 100 % | 98.9 % | 1 | 31 | 0 |
| `ollama:qwen3:8b` (0.4, RTX 4070, English prompt) | 95.8 % | 100 % | 97.9 % | 2 | 30 | 0 |
| `ollama:phi4-mini` (0.4, RTX 4070, English prompt) | 95.8 % | 100 % | 97.9 % | 2 | 31 | 0 |
| `ollama:phi4-mini` (0.4, RTX 4070) | 95.8 % | 100 % | 97.9 % | 2 | 30 | 0 |
| `ollama:phi4-mini` (0.4, CPU only) | 95.8 % | 100 % | 97.9 % | 2 | 31 | 0 |
| `ollama:qwen3.5:4b` (0.4, RTX 4070) | 95.8 % | 100 % | 97.9 % | 2 | 30 | 1 |
| `ollama:gemma3:4b` (0.4, RTX 4070) | 95.7 % | 97.8 % | 96.8 % | 2 | 30 | 0 |
| `ollama:llama3.2:3b` (0.4, RTX 4070) | 100 % | 91.3 % | 95.5 % | 0 | 32 | 0 |
| `ollama:llama3.2:3b` (0.4, RTX 4070, English prompt) | 94.1 % | 69.6 % | 80.0 % | 2 | 32 | 0 |
| `ollama:gemma3:1b` (0.4, RTX 4070) | 94.6 % | 76.1 % | 84.3 % | 2 | 31 | 0 |
| `ollama:qwen2.5:3b` (0.4, RTX 4070) | 100 % | 13.0 % | 23.1 % | 0 | 34 | 0 |

The LLM rows were measured before HawkSift counted attempts instead of lines and waited for
a successful login. That now happens before the LLM sees anything, so they need measuring
again.

Rows marked "English prompt" were measured after the data contract moved to English; the
rest used the earlier Spanish system prompt. With the English prompt, `qwen3:8b` keeps
100 % recall and no failures and flags one more legitimate IP (both users who get their
password wrong); `phi4-mini` gives exactly the same figures as before. `llama3.2:3b` gets
clearly worse (recall 91.3 % → 69.6 %: it misses 12 campaign IPs and both web scans), so
it is no longer a recommended option.

In 0.3 the LLM removed the false positives but did not see the slow or distributed
attacks, because they never reached it. In 0.4 they do, with a context note that lets it
judge IPs with only one or two lines. The 4B model mistyped the IP in 6 of 31 answers
(`203.0._113.207`), which the adapter rejects and where the heuristic engine decides.
Qwen3 8B fails none, detects every attack and leaves a single false positive (one of the
two users who get their password wrong). It takes about 15 s per call because it reasons
before answering; the full benchmark, about 7 minutes.

The 3–4B models without reasoning run the benchmark in under a minute with a GPU
(`phi4-mini` in about 3.5 minutes on CPU only) and come close: `phi4-mini` detects
everything with one more false positive than the 8B. `qwen3.5:4b` scores the same but
takes 16 minutes because it reasons. `qwen2.5:3b` almost never flags anything. With 80
IPs, a difference of one false positive is within the noise: what raises recall the most is
the long correlation, not the model size. Figures for the same model can vary somewhat
between GPU and CPU (`llama3.2:3b` dropped to 82.6 % recall on CPU).

CI runs `evaluate --baseline bench/baseline.json` and fails if any figure gets worse. If a
change improves them, update the baseline in the same PR so the diff shows it:

```bash
python -m hawksift.cli evaluate --seed 42 --write-baseline bench/baseline.json
```

## E2E test in a VM

`scripts/e2e_vm.sh` tests the analyzer against a real UFW in an Ubuntu 24.04 VM with
[Multipass](https://multipass.run/). It launches the `aisoc-e2e` VM (or reuses the existing
one), mounts the repo, installs the package in a venv, enables UFW after allowing OpenSSH
and runs, as root, `python -m hawksift.cli --auto-block` with `GROQ_API_KEY=invalid` (to
force the heuristic fallback) on a synthetic `auth.log`:

```bash
scripts/e2e_vm.sh            # keeps the VM for inspection: multipass shell aisoc-e2e
scripts/e2e_vm.sh --destroy  # deletes it when done
```

It checks `ufw prepend` with IPv4 and IPv6, blocking an SSH attack (rule at `[1]` and a row
in the DB), the whitelist, that an SSH user named "from 10.0.0.1" does not cause that IP to
be blocked, tolerance of non-UTF-8 bytes, rollback on expiry and exit code 0 on SIGTERM. It
prints PASS/FAIL per case and exits with a non-zero code if any fails. It modifies the VM's
firewall: do not run it against a machine that is not disposable.

On Windows, `scripts/e2e_wsl.ps1` runs the same cases in a dedicated WSL2 distro
(`hawksift-e2e`, Ubuntu 24.04), separate from the ones you already have, and reuses it on
later runs:

```powershell
pwsh scripts/e2e_wsl.ps1            # keeps it: wsl -d hawksift-e2e
pwsh scripts/e2e_wsl.ps1 -Destroy   # deletes it when done (wsl --unregister)
```

## Security controls

- LLM responses are validated before they can trigger an action.
- Only IPs present in the collected evidence are acted on: an IP proposed by the LLM or by
  the fallback that does not appear in the logs is discarded and logged.
- Logs are sanitized, aggregated and delimited as untrusted evidence before being sent to
  the LLM; instructions found in them are ignored.
- Inference uses a structured `ThreatReport` and switches to a local heuristic fallback on
  transient errors, exceeded quotas or LLM unavailability.
- IPs are checked with `ipaddress`, not only with regular expressions.
- Firewall commands run without `shell=True`.
- An IP with an active block is not unblocked because an older record expired.

This project is educational. Before connecting it to a production environment, test it on
an isolated machine and review the firewall rules it creates by hand.
