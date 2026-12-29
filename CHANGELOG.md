# ReconX Changelog

## [Unreleased]

### Changed

- **Asset identity**: A service is a host, protocol and port; an endpoint is a
  host and URL. Observations of several tools about one of them are merged and
  each tool's own answer is kept. Service and endpoint IDs change.
- **Database upgrade**: An existing database is converted once, on the first
  ingestion. The previous file is kept as `<name>.before-upgrade`.
- **`resolves_to` relations** link a name to its address when DNS, the operator
  or the tool that connected shows it. Reverse DNS names remain aliases.
- **Evidence from earlier runs** of other tools is kept when an asset is seen
  again. It used to be overwritten.
- **Confidence** rises only with independent tools, not with repeated records.
- **Event log**: The `events` table holds what each event reported instead of the
  merged asset so far, which made databases grow with the square of the results.
- **Web and TLS detection** in the port scan follows nmap's service detection
  instead of the port number: TLS on 9443 is `https`, plain HTTP on 8443 is
  `http`, and RPC over HTTP or SSH on 3000 is not probed as a website.
- **Closed and filtered ports** no longer get services or `exposes` relations.
- **IPv6**: Addresses are stored whole, bracketed in URLs, and scanned with `-6`.
- **Finding status**: Findings are `confirmed`, `potential_exposure`,
  `unverified_intelligence` or `observation`. Confirmation needs direct evidence;
  version matches and path names never reach it.
- **Sensitive paths**: Judged by the HTTP response instead of the name alone. A 404
  gives no finding and 401/403 is an observation. Severities are lower.
- **CVE matching**: Uses exact products and affected version ranges. Versions
  outside a range no longer match, and distribution packages are marked.
- **CVE dataset format**: `version_pattern` is replaced by version ranges. Custom
  datasets in the old format are refused with a warning.
- **`vulnerable_to` relations** exist only for confirmed findings. FFUF
  discoveries have the category `discovery` instead of `exposure`.
- **Old databases**: Ingesting into an existing database removes derived findings
  about the same assets that the evidence does not support.
- **FFUF classification**: Results are compared only with nonexistent paths of
  the same status, by redirect target or by title, markup, text and size
  together. 401/403 and redirect wildcards are recognised, a shared title alone
  no longer hides real pages, and a missing baseline limits the confidence.
- **FFUF confidence**: Endpoints, relations and findings carry the confidence of
  the classifier instead of fixed values. One FFUF result alone is at most
  `probable`, and `raw` below 0.60.
- **Scope is default-deny**: Discovered names (PTR, certificates, redirects,
  subfinder, vhost fuzzing) are no longer scanned automatically. Authorise them
  with `--scope`. No tool is asked to follow redirects to another
  host any more.
- **Ctrl-C during ingestion** exits with 130 and marks the run `interrupted`. It
  used to print a traceback or hang, and to leave the run `running`.
- **Exit codes**: `reconx scan` returns 1 when the port scan fails, 2 for an
  invalid target and 130 after Ctrl-C. It used to return 0.
- **Tool timeouts are enforced**: They were ignored while a tool kept running.
  Use `--tool-timeout` for slow targets.
- **Nmap without root**: OS detection is skipped with a note instead of making
  the scan fail.
- **Project positioning**: ReconX is now described as a modular reconnaissance and
  enumeration companion for authorized CTF, Hack The Box, TryHackMe and
  penetration-testing lab environments, not an enterprise attack-surface
  management platform.
- **CLI program description**: Updated to match the revised project positioning.
- **Dependency checks**: Read-only only. ReconX no longer invokes a package
  manager or downloads wordlists. The auto-installer was removed from
  `reconx/runners/deps.py`.
- **Nuclei integration removed**: Nuclei runner, adapter, settings, profile
  entries, sample output, and tests removed. Nuclei vulnerability scanning is
  out of scope for this project.
- **Package keywords**: Replaced `asm`, `attack-surface`, `nuclei` with
  `reconnaissance`, `nmap`, `ffuf`, `ctf`, `pentesting`.
- **Package description**: Updated to "Modular reconnaissance and enumeration
  companion for authorized CTF, Hack The Box, TryHackMe and penetration-testing
  lab environments."

### Added

- **FFUF response bodies**: Captured with `-od` in a private directory with disk
  limits, reduced to derived evidence and deleted during the scan. The evidence
  for every decision is saved as `ffuf_*.evidence`.
- **FFUF response classification** (`reconx/core/ffuf_classification.py`):
  Classifies directory-enumeration responses into `valid_discovery`,
  `probable_discovery`, `auth_restricted`, `inconclusive`, `hard_404`,
  `probable_soft_404`, and `probable_wildcard`. Hard 404s, soft 404s, and
  wildcards are never promoted to confirmed endpoints. Auth-restricted
  (401/403) endpoints are preserved.
- **FFUF baseline calibration**: Six-path origin-specific error baseline built
  from random nonexistent paths before enumeration.
- **`--no-ffuf` flag**: Skips FFUF directory and vhost enumeration.
- **`--wordlist` flag**: Custom wordlist for FFUF enumeration.
- **`__version__`**: Exposed in `reconx/__init__.py` (currently `1.0.0`).
- **GitHub Actions CI**: `.github/workflows/ci.yml` runs pytest on Python 3.11
  and 3.12, checks for conflict markers, and runs ruff/mypy on changed files.
- **Dependency policy tests**: `tests/test_dependency_policy.py` verifies no
  silent dependency installation.

### Fixed

- Live scans never loaded the CVE dataset. It now ships with the package and is
  found from any directory; a missing or invalid dataset is reported.
- Wrong CVE records: CVE-2023-5072 (JSON-Java) was listed for PostgreSQL and
  CVE-2023-45853 (zlib MiniZip) for Dovecot. Ranges and severities follow the NVD.
- CPE 2.2 names such as `cpe:/a:openbsd:openssh:8.9p1` were misread.
- Repeating the final analysis raised the confidence of findings.
- `cve_enrichment_enabled` and `high_value_path_rules_enabled` now have an effect.
- Live FFUF results and their baselines now reach the asset graph, with one file
  per port and virtual host.
- Timeouts and cancellation stop the whole process group of a tool.
- Tool output with markup, control characters or invalid UTF-8 cannot abort a
  scan. Stale or invalid output files are not reported as success.
- enum4linux output is saved in live scans.
- **FFUF output-file path mismatch**: `output_file()` now matches
  `build_command()` so directory-enumeration results are no longer silently
  dropped.
- **LICENSE merge conflict**: Resolved unresolved `<<<<<<< HEAD` markers.
  Restored clean MIT License (copyright fireb3nder 2026).
- **False positives**: Soft-404 and wildcard responses from FFUF are no longer
  reported as discovered directories/endpoints.

### Test Accounting

| Source | Test Functions |
|--------|---------------|
| Pre-existing | 58 |
| New FFUF tests | 57 |
| New dependency policy tests | 2 |
| **Total** | **117** |

Note: Commit `570e9dd` incorrectly states "62 new tests". Actual new FFUF test
functions total 57.

## [1.0.0] — Initial public release

- Initial open-source release of ReconX.
