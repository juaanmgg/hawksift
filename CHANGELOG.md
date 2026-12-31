# Changelog

All notable changes to the project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### ⚠️ Breaking changes

- **Only lines in formats HawkSift knows are analyzed**: sshd through syslog or the
  journal, the access logs of Apache and Nginx (common, combined and with virtual host) and
  the Apache error log. Until now, any suspicious line of any program that mentioned an IP
  counted. HawkSift warns once in its log if it sees suspicious lines it does not
  recognize. There is no option to go back: if you relied on another format, open an issue
  with an anonymized example line.
- **HawkSift stops with an error if you point it at an Nginx error log, at a file that sshd
  writes directly** (`sshd -E` or `-e`) or at a file that mixes syslog lines with web server
  lines, because their contents cannot be trusted. Follow one kind of log per file, use
  the Nginx access log, which has the same 403 and 404 requests, and let sshd log to syslog
  or the journal, its default.
- **The default analyzer is now the heuristic engine** (`--llm heuristic`), not Groq.
  HawkSift starts without a key or network and no log leaves the machine unless you choose
  an LLM. In the benchmark (seed 42) the heuristic engine detects every attack (100 %
  recall, 97.9 % precision). If you used Groq, ask for it explicitly:

  ```bash
  # Before (Groq was implicit)
  GROQ_API_KEY=... hawksift --log /var/log/auth.log
  # Now
  GROQ_API_KEY=... hawksift --log /var/log/auth.log --llm groq
  ```

  Without `--llm groq` the `GROQ_API_KEY` variable is ignored.
- **The data contract is now in English.** Severities are `Low`, `Medium`, `High` and
  `Critical` (formerly `Baja`, `Media`, `Alta` and `Crítica`); the LLM answers with
  `threats`, `type` and `severity` (formerly `amenazas`, `tipo` and `severidad`); the
  `actions` list replaces `acciones_ejecutadas`; JSON logs use the `type` key instead of
  `tipo`; the country fallback is `Unknown`. The system prompt, the schema hint and the
  context notes sent to the LLM are in English too.

  ```bash
  # Before
  hawksift --log /var/log/auth.log --min-severity Alta
  # Now
  hawksift --log /var/log/auth.log --min-severity High
  ```

  `--min-severity` still accepts the Spanish values, case-insensitively, with a warning in
  the log; they stop working in 0.5. **The database migrates itself** the first time 0.4
  opens it: the `amenazas` table becomes `threats` (columns `detected_at`, `country`,
  `type`, `severity`, `expires_at`, `active`) and the values HawkSift wrote in Spanish
  are translated. Back up `threat_intel.db` if you may go back to 0.3, which cannot read
  the new schema. If you queried the database yourself, update the table and column
  names. In Python, `DatabaseManager` methods are renamed: `record_threat`,
  `is_actively_blocked`, `get_expired_ips` and `mark_unblocked`.
- **Benchmark datasets use English scenario names** (`careless_user`, `broken_link`,
  `fast_brute_force`, `slow_brute_force`, `distributed_attack`, `web_scan`) and the
  `type` field in `labels.jsonl`; `generator_version` is now 2. Regenerate datasets
  written with 0.3 (`hawksift generate --out ...`) and baselines
  (`--write-baseline`): the figures do not change.
- **The project is now called HawkSift.** The Python package is `hawksift` (formerly
  `ai_soc`), the distribution is `hawksift` (formerly `ai-soc-log-analyzer`) and there is a
  `hawksift` command in addition to `python -m hawksift.cli`. There is no alias for the old
  name:

  ```bash
  # Before
  python -m ai_soc.cli --log /var/log/auth.log
  # Now
  hawksift --log /var/log/auth.log      # or: python -m hawksift.cli --log ...
  ```

  If you installed it with `pip install -e .`, uninstall the old one and reinstall:
  `pip uninstall -y ai-soc-log-analyzer && pip install -e .`. If you imported the package,
  replace `ai_soc` with `hawksift`. The example Docker image is now called `hawksift`; its
  arguments do not change. The database and the whitelist remain compatible.

- **`--threshold` and `--slow-threshold` count login attempts, not log lines.** sshd writes
  two or three lines per attempt, so mistyping a user name once was enough to be blocked for
  24 h. Several keys offered in one connection count as one attempt, and "message repeated 5
  times" counts as 5. The defaults do not change (3 and 10); if you raised them to make up
  for the extra lines, you can lower them again.

- **HawkSift does not start with a whitelist it cannot trust.** Until now a missing file or a
  line it did not understand only left those IPs unprotected. It now stops with an error if
  the file given with `--whitelist` does not exist, and always if it cannot be read or is not
  in UTF-8. With `--auto-block`, also if the default `whitelist.txt` does not exist or a line
  is not an IP or a CIDR range. Until you fix it, blocks made earlier do not expire. If you
  block without a whitelist, create an empty one:

  ```bash
  # Before
  sudo hawksift --log /var/log/auth.log --auto-block
  # Now
  touch whitelist.txt && sudo hawksift --log /var/log/auth.log --auto-block
  ```

- **The country of blocked IPs is only looked up with `--geoip`.** Until now, with
  `--auto-block`, HawkSift sent each IP to ipwhois.app right before blocking it, and nothing
  said so. It is off by default, and then the country is `Unknown`:

  ```bash
  # Before (implicit)
  sudo hawksift --log /var/log/auth.log --auto-block
  # Now
  sudo hawksift --log /var/log/auth.log --auto-block --geoip
  ```

  With it, HawkSift blocks first and asks later, without holding the analysis. The
  `IP blocked` log line no longer has the country: it goes in its own line.

### Security

- The source IP is read from the exact position where sshd, Apache or Nginx writes it, and a
  line that may have been cut short is not used. Successful logins are recognized the same
  way, and a line of the log is only read once it is complete.

### Added

- Detection of **slow brute force** and **distributed campaigns**. Besides the short
  window, HawkSift counts SSH authentication failures in memory for hours: an IP with many
  spaced-out failures, or many IPs failing against the same user, go to the analyzer with
  a context note made only of counts. New flags for monitoring and `evaluate`:
  `--long-window-hours` (6), `--slow-threshold` (10) and `--campaign-min-ips` (10). In the
  benchmark (seed 42, heuristic engine) recall goes from 9 % to 100 % with no new false
  positives.
- Releases are published automatically from a `vX.Y.Z` tag: on PyPI, as a Docker
  image at `ghcr.io/juaanmgg/hawksift` and as a GitHub release with this CHANGELOG's section. The package now carries its description, README, license,
  classifiers and links for PyPI, and CI checks that it builds (`twine check --strict`).
- Example systemd unit, `packaging/systemd/hawksift.service`, and a Quickstart in the
  README: install in `/opt/hawksift`, follow the `ssh` journal unit in simulation mode,
  database in `/var/lib/hawksift` and whitelist in `/etc/hawksift`.
- `--journal` follows the systemd journal (`journalctl --follow`) instead of a file, for
  Debian 12 and other systems that no longer write `/var/log/auth.log`. `--journal-unit`
  (repeatable) limits it to some units. `--log` and `--journal` are mutually exclusive and
  one of them is required. If `journalctl` cannot start or stops, HawkSift logs why and
  exits with code 1.

  ```bash
  sudo hawksift --journal --journal-unit ssh
  ```

- `scripts/e2e_wsl.ps1`: the E2E test with a real UFW on Windows, in a disposable WSL2
  distro (`hawksift-e2e`), with the same cases as `scripts/e2e_vm.sh`.

### Changed

- A person who gets the password wrong and then logs in is no longer blocked: up to 5
  failures of the same user from the same IP are forgiven. To give them time, an IP with
  fewer than twice `--threshold` attempts, all for one user, is analyzed 30 s after its last
  attempt. In the benchmark (seed 42) false positives go from 3 to 1 with the same recall.
- The heuristic engine also counts failed `keyboard-interactive` logins, not only passwords.
  Wrong SSH keys are not guesses: on their own they do not make it report an IP, and the
  slow brute force and campaign detection ignores them.
- When HawkSift stops, it logs which IPs were waiting for a login and were not analyzed.
- The Docker image moves from Python 3.10, which no longer gets security fixes, to 3.12, and
  installs the exact dependency versions in `uv.lock`. `requirements.txt` is gone: it only
  repeated the minimum versions in `pyproject.toml`. If you installed from it, use
  `pip install .` instead. The package's own requirements do not change.
- `--llm groq` goes through the same OpenAI-compatible adapter as the other providers
  (`https://api.groq.com/openai/v1`, default model `openai/gpt-oss-20b`), and the
  `langchain-groq` dependency is gone, together with `langchain-core`, `langsmith` and
  `orjson`. The install is lighter and `pip-audit` no longer fails on `orjson`
  advisories that HawkSift never used. `--groq-key` and `GROQ_API_KEY` work as before; the
  timeout is now `--llm-timeout` (60 s by default, formerly a fixed 10 s for Groq).

- The whole project is now in English: README, documentation, CHANGELOG, CLI help, log
  and error messages, comments and tests. If you filtered HawkSift's logs by their
  Spanish text, update those filters. The data contract changed too: see "Breaking
  changes".
- Slow and distributed attack detection is on by default: with `--auto-block`, HawkSift
  may block IPs that in 0.3 did not reach the window threshold (for example, an IP with a
  single attempt inside a campaign). The whitelist and `--min-severity` still apply. To go
  back to the previous behavior, raise the thresholds:
  `--slow-threshold 100000 --campaign-min-ips 100000`.
- The LLM receives `<hawksift_context>` blocks with those notes, outside the untrusted
  evidence, and the system prompt explains that they are trustworthy.

### Fixed

- Without `--json-logs`, the log said `Simulated action` or `IP blocked` without the IP or the
  type of attack. It now adds the IP, the type, the severity and the reason, also for threats
  below `--min-severity`, for the country and for blocks that the firewall refuses.
- If HawkSift was cut while it blocked an IP, or could not write to its database, the
  firewall rule could stay forever. It now records the block first, for 2 minutes, and
  extends it when the firewall confirms; whatever is left halfway expires and is
  undone; if the firewall refuses, it is retried until it works.
- An IP blocked again just as its earlier block expired could end up without its rule.
- If the LLM listed the same IP twice, HawkSift blocked it twice.
- On Windows, a rule that somebody had already deleted was retried every minute forever.
- The first entry of a whitelist saved with a byte order mark (some versions of Notepad) was
  ignored, and an IPv4 written as `::ffff:a.b.c.d` did not protect that IPv4.
- On Windows, monitoring a log (`hawksift --log ...`) no longer stops the program that
  writes it from rotating or deleting it: HawkSift opens it sharing the delete permission
  and detects rotation the same way as on Linux.
- With `--window-seconds` below 10 nothing was analyzed: the analysis ran every fixed 10 s
  and the lines had already left the window. Now it runs every 10 s or every half window,
  whichever is smaller.
- The GitHub repository is now `juaanmgg/hawksift` (GitHub redirects the old name). If you
  have a clone, update the remote:
  `git remote set-url origin https://github.com/juaanmgg/hawksift.git`.

## [0.3.0]

### Added

- Benchmark: the `generate` subcommand creates a synthetic, reproducible `auth.log` and
  `access.log` (same seed, same files) with their labels in `labels.jsonl`. It includes
  normal traffic, two false-positive traps (a user who gets it wrong several times and a
  visitor with broken links), fast and slow brute force, distributed attack and web
  scanning. It only uses documentation addresses.

  ```bash
  python -m hawksift.cli generate --out bench-data --seed 42 --hours 6
  ```

- `evaluate` subcommand: replays a labeled dataset through the same pipeline as
  monitoring (with a simulated clock, no firewall or network) and reports precision,
  recall, false positives and their breakdown per scenario. With `--baseline` it returns
  exit code 1 if any figure gets worse; CI runs it on every PR against
  `bench/baseline.json`.

  ```bash
  python -m hawksift.cli evaluate --seed 42 --baseline bench/baseline.json
  ```

- `--llm provider[:model]` option for monitoring and `evaluate`: `groq` (default, as
  before), `ollama`, `lmstudio`, `openrouter`, `custom` (any OpenAI-compatible server at
  `--llm-url`) or `heuristic` (no LLM). With `ollama` or `lmstudio` running locally, the
  logs do not leave the machine. New options `--llm-url`, `--llm-key` (or `LLM_API_KEY`)
  and `--llm-timeout`.
- `evaluate` accepts several `--llm` and adds a comparison table, and reports LLM failures
  (cycles in which the heuristic engine decided).

  ```bash
  python -m hawksift.cli evaluate --llm heuristic --llm ollama:qwen3.5:9b --llm groq
  ```

- Monitoring can also be invoked as `python -m hawksift.cli watch --log ...`; without a
  subcommand it works as before.

### Changed

- `GROQ_API_KEY` is only required with `--llm groq` (the default); with
  `--llm heuristic` or a local provider it is not needed.

## [0.2.0]

### ⚠️ Breaking changes

- **`soc_agent.py` is removed** along with the `hawksift.compat` module. The only entry
  point is `python -m hawksift.cli` (the arguments are the same):

  ```bash
  # Before
  python soc_agent.py --log /var/log/auth.log
  # Now
  python -m hawksift.cli --log /var/log/auth.log
  ```

- `hawksift.services.analyzer.normalize_threats`, only used by the legacy facade, is
  removed.
- `langchain-core` and `requests` are no longer direct dependencies.
- **New default threshold `--min-severity Media`:** `Baja` severity threats, which used
  to be blocked, are now recorded as ignored. To get the previous behavior back use
  `--min-severity Baja` (`Medium` and `Low` since 0.4).

#### Database migration in Docker

If you mounted `threat_intel.db` as a file (`-v "$(pwd)/threat_intel.db:/app/threat_intel.db"`),
move it to a data directory and mount that directory. That way SQLite's `-wal` and `-shm`
files persist too:

```bash
mkdir -p data
mv threat_intel.db data/   # and threat_intel.db-wal / -shm if they exist
docker run ... -v "$(pwd)/data:/app/data" hawksift ... --db /app/data/threat_intel.db
```

### Security

- The analyzer only acts on IPs present in the collected evidence: an IP proposed by the
  LLM or by the heuristic fallback that does not appear in the logs is discarded, so that a
  prompt injection cannot trigger arbitrary blocks.
- The whitelist accepts IPs and CIDR ranges, compares normalized addresses and always
  includes `127.0.0.0/8` and `::1`.
- UFW blocks with `ufw prepend deny`, so the rule sits ahead of earlier `allow` rules (for
  example `allow 22/tcp`).

### Added

- Log collector with IPv4 and IPv6 that recognizes 403/404 in Apache and Nginx access
  logs.
- `--cooldown-seconds` option: IPs with an active block or recently sent to the analyzer
  are not resent to the LLM.
- `--db` option to choose the SQLite database path. The Docker example mounts a data
  directory so the `-wal` and `-shm` files persist.
- `--min-severity` option to set the minimum severity that gets blocked (see "Breaking
  changes" for its default).
- `whitelist.example.txt`.

### Fixed

- An attack that arrived all at once followed by silence was never analyzed: the periodic
  analysis only triggered when a new line arrived. Now it also triggers when idle (found
  with the VM E2E test).
- A SIGTERM received while querying the LLM was treated as an LLM failure and the process
  kept running: `GracefulShutdown` now inherits from `BaseException`.
- A one-off failure in an analysis cycle (locked SQLite, GeoIP, firewall...) stopped the
  process. Now it is logged, monitoring continues and the affected IPs are retried.
- A one-off failure in the rollback stopped its thread silently and expired IPs stayed
  blocked until a restart. Now it is logged and retried on the next pass.
- With `--json-logs` errors were logged without their cause: they now include the
  traceback in the `exception` field.
- `LogTailer` tolerates non-UTF-8 bytes and does not lose lines after a rotation or a
  truncation.
- The Docker image installs the package and starts with `python -m hawksift.cli`.
