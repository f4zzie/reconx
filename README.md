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
6. **Phase 5: Analysis** — correlates everything into an asset graph, looks up CVE candidates for the reported versions, and labels every finding by what it claims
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
│   ├── service_identity.py  # What nmap's port entries say: web, TLS, RPC, guess or answer
│   ├── reconcile.py         # Joins runs, names and addresses; upgrades old databases
│   ├── evidence.py          # Provenance tracking
│   ├── dedup.py             # Identity-based deduplication
│   ├── correlation.py       # CVE lookup + assessment of sensitive paths
│   ├── orchestrator.py      # Ingestion pipeline
│   └── storage.py           # SQLite persistence
├── enrichment/              # CVE intelligence
│   ├── cpe.py               # CPE 2.2 and 2.3 parsing
│   ├── cpe_generator.py     # Product identification from scanner output
│   ├── versions.py          # Version parsing and affected ranges
│   ├── dataset.py           # Dataset loading and validation
│   └── cve_enrichment.py    # CVE enrichment pipeline
├── data/cve_dataset.json    # Bundled CVE records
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

## Findings

Every finding says what it claims (`status`) apart from how certain it is
(`confidence`, and the tier derived from it):

| Status | Meaning |
|---|---|
| Confirmed | A check observed the flaw itself. **No current ReconX module does this**, so scans report none |
| Potential exposure | A sensitive path answered with content, for example `/.env` with HTTP 200. The content was not checked |
| Unverified intelligence | Inferred from a version or a path name, or from responses that disagree |
| Observation | A fact without a security claim: a discovered page, a login page, an HTTP 401/403 |

- 404, 410, other 4xx and 5xx answers, and empty files, produce no finding.
- A finding is never more certain than the endpoint or service it is about.
- Findings are computed from the final asset graph. Repeating the analysis gives
  the same result, and findings that the evidence no longer supports are removed
  from the database.
- `vulnerable_to` relations exist only for confirmed findings. All findings are
  linked to their asset with `observed_on`.

### CVE candidates

ReconX compares the reported version with the affected ranges of a small dataset
that ships with the package (8 CVEs for nginx, Apache Tomcat, OpenSSH, OpenSSL
and PostgreSQL; taken from the NVD and checked against vendor advisories on
2026-12-28). **It is not a vulnerability scanner**: no result only means that
none of these CVEs matched.

- Products are matched by exact vendor and product, from the scanner's CPE or a
  table of known names. Ambiguous names such as a bare `Apache` are not looked up.
- Unclear versions (`9.6.0 or later`, `4.X`) are not compared. The reason is
  stored on the service as `cve_enrichment`.
- Packages from Ubuntu, Debian, Red Hat and others get fixes without a new
  upstream version. Such matches have half the confidence; check the package version.
- The evidence holds the original scanner text, the matched version and range, the
  conditions of the CVE, and the source and checksum of the dataset.

Set `correlation.cve_dataset_path` (or `RECONX_CORRELATION__CVE_DATASET_PATH`) to
use your own file in the format of `samples/cve_dataset.json`. A missing or invalid
file is reported as a warning, and the scan continues without CVE candidates.

## Asset Graph

Observations of nmap, httpx, ffuf, whatweb and wafw00f are merged when they have the
same identity, never because names or banners look alike:

| Asset | Identity |
|---|---|
| Host | Its address, or its name. The two are separate hosts, joined by `resolves_to` |
| Port | Host, protocol (TCP or UDP) and number |
| Service | Host and port. The name, product and version can differ between tools |
| Endpoint | The URL, with scheme, name, port, path and query |

- Virtual hosts on one address and port stay separate, each with its own endpoints.
- `resolves_to` needs DNS, a `--scope NAME=IP` entry, or a tool that reports where it
  connected. A name from reverse DNS is only listed as an alias of the address.
- A service known by name joins its address only if the name resolves to exactly one.
- Each tool's own answer is kept under `observations` of the service. Differing
  products or versions are listed as `conflicts` in its metadata, and CVE candidates
  are not reported for versions that contradict each other.
- A service is taken for a website because of what nmap or a probe saw. The port number
  decides only if nmap could not identify the service.

| Relation | From → to |
|---|---|
| `resolves_to` | Name → address |
| `exposes` | Host → open port, or host → endpoint |
| `runs` | Port → service |
| `contains` | Service → endpoint that it answered for |
| `observed_on`, `vulnerable_to` | Finding → asset, see above |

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
investigation and correlation. Ingesting more files into the same database adds to
the graph: a new scan replaces the same tool's old answer and keeps those of others.
A database of an older version is converted once, and a copy is kept beside it.

## Testing

```bash
PYTHONPATH=. python3 -m pytest tests/ -xvs
```

The tests cover classification logic, runner command construction, adapter
ingestion, pipeline integration, and end-to-end ingestion. Tests that need the
real ffuf run against localhost only and are skipped when it is not installed.

## License

MIT. See LICENSE.
