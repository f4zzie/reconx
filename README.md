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

# Also scan a virtual host you are authorised to test
reconx 10.10.11.5 --scope app.target.htb

# Legacy: ingest existing scan files
reconx ingest nmap.xml httpx.jsonl --profile deep
```

That's it. No long setup commands. No feeding files manually.

## What Happens When You Run It

```
reconx target.htb
```

1. **Checks dependencies** — reports missing tools and wordlists without installing them.
2. **Phase 1: Port Scan** — full nmap with service detection, and OS fingerprinting when run as root
3. **Phase 2: HTTP Probe** — httpx against discovered web ports, tech stack detection
4. **Phase 3: Dir Enum** — ffuf with seclists against each web port (skipped with `--no-ffuf`)
5. **Phase 4: Optional web checks** — Nikto and WPScan remain conditional.
6. **Phase 5: Analysis** — correlates everything into an asset graph, enriches with CVE data, scores findings
7. **Reports** — Rich TUI with severity-colored findings, saves full results to workspace

## Scope

Only the target you type is scanned. Names found in PTR records, certificates,
redirects, subdomain lists or vhost fuzzing are listed as observations and get no
traffic until you add them with `--scope` (repeatable):

| Entry | Authorises |
|---|---|
| `--scope app.target.htb` | This exact name, at an address that is already authorised. Without DNS it is reached at the target's address with a `Host` header, so `.htb` names work without `/etc/hosts` |
| `--scope app.target.htb=10.10.11.6` | This exact name at this address; DNS is not used |
| `--scope 10.10.11.6` | This address |
| `--scope 10.10.11.0/28` | Addresses that authorised names may resolve to; starts no scans by itself |

There are no wildcards, and a name does not include its subdomains. Names are
resolved once and connections use that address. Every decision and its reason is
saved in `scope.json` in the workspace. Vhost fuzzing runs for authorised domains
only, and directory enumeration covers the target and each `--scope` host.

For a domain target, subfinder queries its public sources about the name.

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
│   ├── process.py           # Subprocess deadlines and process-group cleanup
│   ├── nmap_runner.py       # Nmap execution (quick/full/stealth modes)
│   ├── httpx_runner.py      # HTTP probing with tech detection
│   └── ffuf_runner.py       # Directory enumeration with seclists
├── recon/                   # Recon orchestration
│   ├── target.py            # Target parsing (IP/domain/CIDR)
│   └── pipeline.py          # Phase-based recon flow
├── core/                    # Analysis engine
│   ├── scope.py             # Default-deny scope policy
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
| `--scope ENTRY` | Authorise one more destination (see [Scope](#scope)); repeatable |
| `--tool-timeout SECONDS` | Time limit for each tool run, instead of the built-in limits |
| `--mode MODE` | Scan mode: quick, web, full (default: full) |
| `--output-dir DIR` | Custom output directory |
| `--debug` | Enable debug output |

Exit codes: `0` scan finished, `1` nmap is missing or the port scan failed, `2`
invalid arguments or target, `130` cancelled with Ctrl-C (finished phases are
still analysed).

## FFUF Response Classification

FFUF directory-enumeration results are classified before any endpoint is created.
This prevents false positives from soft-404 pages, wildcard responses, and
hard 404s being reported as discovered directories.

| Classification | Meaning | Endpoint Created? |
|---|---|---|
| `valid_discovery` | HTTP 2xx, differs from nonexistent paths | Yes |
| `probable_discovery` | HTTP 3xx to another target, or a 2xx with a weak baseline | Yes |
| `auth_restricted` | HTTP 401/403 that differs from nonexistent paths | Yes (preserved) |
| `inconclusive` | Resembles nonexistent paths, or nothing to compare with | Yes (preserved) |
| `hard_404` | HTTP 404 Not Found | No |
| `probable_soft_404` | HTTP 2xx error page | No |
| `probable_wildcard` | The response any path gets (2xx, 3xx, 401 or 403) | No |

The terminal, `analysis.json` and the database show the same confidence for a
result. The reasons for every decision, including rejections, are saved next to
the ffuf output as `ffuf_*.evidence`.

### Calibration

Before enumeration, ReconX probes six random nonexistent paths on the target
origin without following redirects. Results are compared only with nonexistent
paths that returned the same status: by redirect target, or by title, markup,
text and size together. A shared title alone never rejects a result. If the
probes fail, confidence is limited to 0.55 and the terminal shows a warning.

FFUF saves response bodies to a private directory in the workspace while it
runs. ReconX derives hashes, titles and comparison numbers from them and deletes
them during the scan (limits: about 1 MB per file, 64 MB in total).

### Limitations

- **Some error pages remain inconclusive**, for example when every page of a
  site has the same title and unrelated text. They are listed as unverified.
- **FFUF's own calibration (`-ac`) can hide real endpoints** whose size matches
  an error page. ReconX never sees those.
- **Killing ReconX with SIGKILL** leaves the temporary `.ffuf-bodies-*`
  directory in the workspace. Any other end of a scan removes it.
- **Imported FFUF files** have no baseline or bodies, so 2xx and 3xx results are
  inconclusive.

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

The tests cover classification logic, runner command construction, adapter
ingestion, pipeline integration, and end-to-end ingestion. Tests that need the
real ffuf run against localhost only and are skipped when it is not installed.

## License

MIT. See LICENSE.
