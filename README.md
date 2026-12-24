# ReconX

```
	____                      _  __
   / __ \___  _________  ____| |/ /
  / /_/ / _ \/ ___/ __ \/ __ \   /
 / _, _/  __/ /__/ /_/ / / / /  |
/_/ |_|\___/\___/\____/_/ /_/_/|_|
```

ReconX is a modular reconnaissance and enumeration companion for authorized
CTF, Hack The Box, TryHackMe and penetration-testing lab environments.

> **For authorized use only.** Only scan targets you own or have explicit permission to test.

Built for personal use on Hack The Box labs, now open-sourced for others who want a streamlined recon workflow.

Contributions are welcome from anyone.

## Usage

```bash
# Full recon — nmap + httpx + ffuf + analysis
reconx target.htb

# Quick — port scan only
reconx target.htb --quick

# Web-focused — ports + HTTP probe + dir enum + optional checks
reconx target.htb --web

# Domain target
reconx target.htb --mode full

# Custom output directory
reconx target.htb --output-dir ./reconx-output

# Disable FFUF directory enumeration
reconx target.htb --no-ffuf

# Custom wordlist for FFUF
reconx target.htb --wordlist /path/to/wordlist.txt

# Legacy: ingest existing scan files
reconx ingest nmap.xml httpx.jsonl --profile deep
```

That's it. No long setup commands. No feeding files manually.

## What Happens When You Run It

```
reconx target.htb
```

1. **Checks dependencies** — reports missing tools and wordlists without installing them.
2. **Phase 1: Port Scan** — full nmap with service detection, OS fingerprinting
3. **Phase 2: HTTP Probe** — httpx against discovered web ports, tech stack detection
4. **Phase 3: Dir Enum** — ffuf with seclists against each web port (skipped with `--no-ffuf`)
5. **Phase 4: Optional web checks** — Nikto and WPScan remain conditional.
6. **Phase 5: Analysis** — correlates everything into an asset graph, enriches with CVE data, scores findings
7. **Reports** — Rich TUI with severity-colored findings, saves full results to workspace

## Install

Dependency checks are read-only. ReconX no longer invokes a package manager or
downloads wordlists. Remove the obsolete `--no-install` option from existing scripts.

```bash
cd ~/reconx
# Run directly (Kali/Parrot — tools pre-installed):
PYTHONPATH=. python3 -m reconx target.htb

# Or add alias to .zshrc:
echo 'alias reconx="PYTHONPATH=~/reconx python3 -m reconx"' >> ~/.zshrc
source ~/.zshrc
reconx target.htb
```

## Architecture

```
reconx/
├── runners/                 # Tool execution
│   ├── deps.py              # Check tool and wordlist availability
│   ├── base.py              # Abstract runner framework
│   ├── nmap_runner.py       # Nmap execution (quick/full/stealth modes)
│   ├── httpx_runner.py      # HTTP probing with tech detection
│   └── ffuf_runner.py       # Directory enumeration with seclists
├── recon/                   # Recon orchestration
│   ├── target.py            # Target parsing (IP/domain/CIDR)
│   └── pipeline.py          # Phase-based recon flow
├── core/                    # Analysis engine
│   ├── assets.py            # Typed asset graph (Host/Port/Service/Endpoint/Finding)
│   ├── evidence.py          # Provenance tracking
│   ├── dedup.py             # Identity-based deduplication
│   ├── correlation.py       # CVE matching + endpoint pattern detection
│   ├── orchestrator.py      # Ingestion pipeline
│   └── storage.py           # SQLite persistence
├── enrichment/              # CVE intelligence
│   ├── cpe_generator.py     # CPE 2.3 candidate generation
│   └── cve_enrichment.py    # CVE enrichment pipeline
├── adapters/                # Scanner output parsers
│   ├── ffuf_adapter.py      # FFUF result ingestion with response classification
│   ├── http_adapter.py      # HTTP probe output parsing
│   └── nmap_adapter.py      # Nmap output parsing
├── cli/                     # CLI entrypoint
├── ui/                      # Rich TUI rendering
├── config/                  # Settings (YAML/env vars)
└── tests/                   # Unit + integration tests
```

## Scan Modes

| Mode | What it does | Use when |
|---|---|---|
| `--quick` | nmap top-1000 ports only | Initial recon, fast triage |
| `--web` | nmap + httpx + ffuf | Web app targets |
| `--full` | Everything, all ports, deep scan | Full engagement (default) |

## CLI Options

| Option | Description |
|---|---|
| `--no-ffuf` | Skip FFUF directory and vhost enumeration |
| `--wordlist PATH` | Custom wordlist for FFUF enumeration |
| `--mode MODE` | Scan mode: quick, web, full (default: full) |
| `--output-dir DIR` | Custom output directory |
| `--debug` | Enable debug output |

## FFUF Response Classification

FFUF directory-enumeration results are classified before any endpoint is created.
This prevents false positives from soft-404 pages, wildcard responses, and
hard 404s being reported as discovered directories.

| Classification | Meaning | Endpoint Created? |
|---|---|---|
| `valid_discovery` | HTTP 2xx, does not match error baseline | Yes |
| `probable_discovery` | HTTP 3xx redirect, not resembling baseline | Yes |
| `auth_restricted` | HTTP 401/403 — requires authentication | Yes (preserved) |
| `inconclusive` | Insufficient evidence for soft-404 analysis | Yes (preserved) |
| `hard_404` | HTTP 404 Not Found | No |
| `probable_soft_404` | HTTP 2xx matching error baseline (body/title/shape) | No |
| `probable_wildcard` | Same content for all paths (zero-variance baseline) | No |

### Calibration

Before enumeration, ReconX probes six random nonexistent paths on the target
origin to build an error baseline. This baseline is origin-specific and is used
to distinguish genuine discoveries from error pages. Calibration requires making
requests to the selected target; if the target is unreachable, classification
falls back to status-code heuristics.

### Limitations

- **Response body capture is not yet integrated.** Ordinary FFUF JSON output
  does not include a response body, so soft-404 detection relies on title,
  length, and shape matching. Dynamic soft-404 responses whose body and title
  both vary per request may remain inconclusive.
- **Some dynamic soft-404 responses may remain inconclusive.** When evidence is
  insufficient, observations are preserved rather than treated as confirmed
  discoveries.
- **Calibration requires requests to the selected target.** Unreachable targets
  produce an empty baseline, reducing classification accuracy.

## Output Formats

- **JSON analysis** — `analysis.json` in the workspace directory, produced by the
  orchestrator ingestion pipeline.
- **SQLite persistence** — `reconx.db` in the workspace directory, storing the
  asset graph (Host, Port, Service, Endpoint, Finding) and relations.
- **Rich TUI** — Terminal UI with severity-colored findings displayed during
  and after the scan.

## Evidence and Persistence

Every discovered asset carries evidence metadata tracing back to its source
file and tool. FFUF records retain the raw ffuf output on the `Endpoint`
evidence for debugging. The asset graph is persisted to SQLite for later
investigation and correlation.

## Testing

```bash
PYTHONPATH=. python3 -m pytest tests/ -xvs
```

117 tests cover classification logic, runner command construction, adapter
ingestion, pipeline integration, and end-to-end ingestion.

## License

MIT. See LICENSE.
