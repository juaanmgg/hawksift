# Architecture

The analyzer keeps a sequential pipeline and separates the domain from external effects.
The entry point is `python -m hawksift.cli` (`src/hawksift/cli.py`).

```mermaid
flowchart LR
    Logs[LogTailer] --> Analyzer[SOCAnalyzer]
    Analyzer --> Sanitizer[LogSanitizer]
    Analyzer --> LLM[OpenAICompatibleDetector]
    Analyzer --> Fallback[HeuristicFallbackAnalyzer]
    Analyzer --> Domain[Domain models]
    Analyzer --> Firewall[FirewallAdapter]
    Analyzer --> Database[DatabaseManager]
    Analyzer -. only with --geoip .-> GeoIP[HTTPXGeoIPAdapter]
    Firewall --> UFW[UfwAdapter]
    Firewall --> Netsh[NetshAdapter]
    Rollback[RollbackWorker] --> Database
    Rollback --> Firewall
```

Relevant module tree:

```text
src/hawksift/
├── cli.py
├── providers.py
├── bench/{generator,evaluation}.py
├── domain/models.py
├── adapters/
│   ├── database.py
│   ├── geo.py
│   ├── journal.py
│   ├── llm.py
│   ├── openai_compat.py
│   └── firewall/{base,ufw,netsh}.py
├── common/logging.py
└── services/
    ├── analyzer.py
    ├── attempts.py
    ├── candidates.py
    ├── collector.py
    ├── correlation.py
    ├── countries.py
    ├── cycle.py
    ├── heuristic.py
    ├── log_lines.py
    ├── monitor.py
    ├── rollback.py
    ├── sanitizer.py
    ├── tailer.py
    └── whitelist.py
```

## Layers

- **Domain** (`src/hawksift/domain`): threat contracts and validation; knows nothing about
  infrastructure.
- **Adapters** (`src/hawksift/adapters`): SQLite, firewall commands and `JournalTailer`
  (`journalctl --follow`, an alternative line source to `LogTailer`), isolating external
  effects.
- **Services** (`src/hawksift/services`): `SOCAnalyzer` coordinates sanitization
  (`LogSanitizer`), structured detection (`OpenAICompatibleDetector`) and
  `HeuristicFallbackAnalyzer`; `LogTailer` and `RollbackWorker` isolate the I/O and
  rollback loops. The analyzer writes the row of a block before touching the firewall, with
  a short expiry that it extends afterwards, so the rollback undoes whatever is cut halfway. `WindowMonitor` keeps the sliding window and triggers the analysis also
  when idle, `log_lines` recognizes the exact formats of sshd, the Apache/Nginx access log
  and the Apache error log (any other line has no source IP) and refuses the logs in which
  clients can write whole lines, `collector` groups suspicious lines by that IP (IPv4/IPv6),
  `attempts` turns lines into login attempts, `CandidateSelector` applies the threshold,
  gives a person time to log in, avoids resending IPs with an active block or in cooldown and
  `Whitelist` resolves exempt IPs and CIDR ranges. `LongTermCorrelator` watches every line
  for hours (slow brute force per IP, distributed campaigns per SSH user) and
  `run_analysis_cycle` (`cycle.py`) merges its findings with the short window's, with a
  context note per IP; monitoring and the benchmark use that same cycle.
- **GeoIP** (`src/hawksift/adapters/geo.py`): `HTTPXGeoIPAdapter` uses HTTPS, a timeout,
  retries and a TTL cache. It only exists with `--geoip`, and `CountryRecorder` calls it
  from its own thread once the IPs are blocked and recorded.
- **Benchmark** (`src/hawksift/bench`): `generator` creates labeled, reproducible synthetic
  scenarios; `evaluation` replays them through the real pipeline (simulated clock, a
  firewall that only takes notes, temporary SQLite, no GeoIP) and computes the
  metrics.
- **Ports** (`src/hawksift/domain/ports.py`): `ThreatDetector` is the contract for any LLM;
  `SOCAnalyzer` accepts `None` to use only the heuristic engine.
- **LLM providers**: `OpenAICompatibleDetector` (`adapters/openai_compat.py`, httpx)
  implements `ThreatDetector` for every provider, Groq included; `adapters/llm.py` only
  holds the shared system prompt. `providers.py` turns `--llm provider[:model]` into a
  URL, a model and a key.
- **CLI** (`src/hawksift/cli.py`): wires the adapters and services together and runs the
  monitoring loop.

## Data contracts

- `ThreatItem`: `ip` is a valid IP address, `type` is text and `severity` is one of
  `Low`, `Medium`, `High` or `Critical`. `SeverityEnum.parse` also accepts the Spanish
  values used up to 0.3 (`Baja`, `Media`, `Alta`, `Crítica`) until 0.5.
- `ThreatReport`: holds a list of `ThreatItem` under `threats`.
- `DatabaseRecord`: a persisted threat with an optional `id`, expiry, active state and the
  same classification data. In SQLite it is a row of the `threats` table; a 0.3 database
  (`amenazas` table, Spanish columns) is migrated in place when `DatabaseManager` opens
  it.
- `FirewallAdapter.block_ip` and `unblock_ip` return `True` only if the system command
  finishes successfully.
