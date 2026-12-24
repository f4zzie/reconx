# ReconX Changelog

## [Unreleased]

### Changed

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
