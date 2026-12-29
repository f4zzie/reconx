# FFUF Validation Design

**Category:** FFUF directory enumeration validation
**Project:** ReconX
**Status:** Implemented
**Date:** 2026-12-28

---

## Overview

This document describes the validation design for FFUF directory enumeration
results in ReconX. The goal is to eliminate false positives (nonexistent pages
reported as valid endpoints) while preserving genuine discoveries and
authentication-restricted endpoints.

## Classification Model

### Classification Labels

| Label | Meaning | Endpoint Worthy? | False Positive? |
|-------|---------|-------------------|-----------------|
| `valid_discovery` | HTTP 2xx, differs from nonexistent paths | Yes | No |
| `probable_discovery` | HTTP 3xx to another target, or a 2xx with a weak baseline | Yes | No |
| `auth_restricted` | HTTP 401/403 that differs from nonexistent paths | Yes | No |
| `inconclusive` | Resembles nonexistent paths, or nothing to compare with | Yes | No |
| `hard_404` | HTTP 404 Not Found | No | Yes |
| `probable_soft_404` | HTTP 2xx error page | No | Yes |
| `probable_wildcard` | The response any path gets (2xx, 3xx, 401, 403) | No | Yes |

### Design Principle: No False Negatives on Ambiguous Evidence

When evidence is insufficient to classify a response as a soft 404 or wildcard
(e.g. imported ffuf JSON without response bodies), the observation is reported
as `inconclusive` and **preserved** as an endpoint-worthy candidate. This
prevents suppressing genuine endpoints due to incomplete data.

## Baseline Profile

### Construction

`_build_ffuf_baseline(url)` probes 6 random nonexistent paths of different
lengths on the target origin, before ffuf starts:

```
/reconx-null-{session_seed}-{index}-{random letters}
```

Each probe:
- Goes to the pinned address of an authorised origin; others are not contacted
- Does not follow redirects, uses ffuf's User-Agent and ffuf's 5 MB body limit
- Accepts self-signed certificates in the probe client only; nothing else in
  ReconX is affected
- Is measured like ffuf measures: words = spaces + 1, lines = newlines + 1
- Tolerates connection failures (reduces the sample count, doesn't crash)

If ten or more results share an error status that no probe got, the origin is
probed again and both baselines are merged. This is what a WAF that starts to
block during the scan looks like.

### Weak baselines

With no samples, fewer than 3 samples, or only 429/5xx samples, no label gets a
confidence above 0.55, `valid_discovery` becomes `probable_discovery`, the
reason is recorded and the terminal shows a warning.

### Comparison

A result is compared only with nonexistent paths that returned the **same
status code**. If none did, the status itself is the evidence.

| Evidence | Decision |
|----------|----------|
| Redirect to the same target (the requested word may appear in it) | `probable_wildcard` |
| Redirect to another target | `probable_discovery` |
| Byte-identical body | rejected |
| Same title **and** markup **and** text **and** comparable length | rejected |
| Same title and markup, mostly random text, page says "not found" or is a 4xx/5xx | rejected |
| Same title and markup only, or similar sizes only | `inconclusive` |
| No body: exactly equal length, words and lines (128+ bytes, or 4xx/5xx) | rejected |
| No body, sizes of nonexistent paths vary by more than 1.5x | `inconclusive` |
| Otherwise | `valid_discovery` / `auth_restricted` |

A title never rejects a result by itself. How much title, markup and text may
differ is learned from how the six samples differ among themselves.
A page that says "not found" may add up to five new words, such as a request id.

## Response Bodies

ffuf runs with `-od` into `.ffuf-bodies-*` (mode 0700) in the scan workspace.
`resultfile` in the ffuf JSON names the file of exactly that result; status and
length must also agree. Files are named after the MD5 of their content, so a
worker thread can recognise finished ones, derive the evidence and delete them
while ffuf is still running (`reconx/runners/body_capture.py`).

- Kept: SHA-256, title, length, and the numbers of the comparison. Not kept: the
  body or its text.
- Per-file limit: about 1 MB. Total limit: 64 MB. ffuf has no limit of its own,
  so the directory is polled and files are dropped from a quarter of the limit.
- Missing, unreadable, oversized, malformed or dropped bodies leave a note on
  the result, which is then judged by sizes only.
- The directory is removed after success, failure, timeout, Ctrl-C, SIGTERM and
  SIGHUP. SIGKILL cannot be handled and leaves it in the workspace.
- `ffuf_*.evidence` (JSON) next to the ffuf output records the baseline, label,
  confidence, reasons and derived evidence of every result, rejected ones too.

## Emission Rules

### Adapter (`reconx/adapters/ffuf_adapter.py`)

For every ffuf record:

1. **Always** emit a `Host` asset (cheap, useful for graph context)
2. **If false positive** (hard_404, probable_soft_404, probable_wildcard):
   - Host only; no `Endpoint`, no `Finding`; return count = 1
3. **If endpoint worthy** (valid_discovery, probable_discovery, auth_restricted, inconclusive):
   - Emit `Endpoint` asset with raw ffuf record on evidence
   - `Endpoint`, its evidence, relations and `Finding` all carry the confidence
     of the classifier
   - `Finding` tier: `probable` from 0.60, else `raw`. One tool alone never
     reaches `validated`
   - Return count = 2 (host + finding)

### Pipeline (`reconx/recon/pipeline.py`)

- `_classify_ffuf_results(path, baseline)` returns one `FFUFClassification` per
  record, used for terminal display and baseline storage
- `ffuf_baselines` dict on `ReconResult`, keyed by output file path, enables
  identical classification when results are imported later

## Baseline Wiring

### Runtime (live scan)

```
ReconPipeline._build_ffuf_baseline(url) → BaselineProfile
  → stored in ReconResult.ffuf_baselines[output_file_path]
  → passed to Orchestrator via extra_context_metadata["ffuf_baselines"]
  → FfufAdapter._baselines_from_context(context) → self._baselines
  → _baseline_for(source_path) → per-record baseline
```

### Imported (JSON/CSV)

Same `ResponseClassifier` logic applied. Baseline injected via
`context.metadata["ffuf_baselines"]`, keyed by source file path (full path or
filename). Missing baseline → inconclusive (preserved).

Body evidence takes the same route as `ffuf_bodies`, keyed by output file and
then by `resultfile`.

## ffuf Flags Used

| Flag | Purpose |
|------|---------|
| `-ac` | Auto-calibrate against responses (reduces static soft-404/wildcard) |
| `-ach` | Per-host calibration (vhost enumeration) |
| `-fc 404` | Filter out 404 responses (ffuf side) |
| `-mc 200,201,204,301,302,307,308,401,403,405,500` | Match codes of interest (includes auth codes) |
| `-o` / `-of json` | JSON output for parsing |
| `-od` | Response bodies, temporary |
| `-timeout` | Request timeout |
| `-t` | Thread count |

`-ac` helps static soft-404/wildcard but cannot catch dynamic soft 404s
(unique body per request). The baseline classifier handles those.

## Safeguards

1. **No silent dependency installation:** `_resolve_wordlist()` returns a
   hardcoded fallback path (`/usr/share/wordlists/dirb/common.txt`) if no
   wordlist is resolved — it never attempts to download or install anything.

2. **`--no-ffuf` is honored:** When `no_ffuf=True`, directory enumeration and
   vhost enumeration are skipped. `ffuf_baselines` is empty on the result.

3. **`--wordlist` reaches ffuf:** The caller's wordlist is passed via `-w` in
   `build_command()`. Verified by test.

4. **Raw output preserved:** The complete ffuf record is stored on `Endpoint`
   evidence metadata (`raw` field) for debugging, even when suppressed as a
   false positive.

5. **Identical rules for runtime and imported results:** Both paths use
   `ResponseClassifier` with the same baseline matching logic.

## Test Coverage

| Test File | Focus |
|-----------|-------|
| `tests/test_ffuf_classification.py` | Classification labels, baseline, fingerprinting |
| `tests/test_ffuf_baseline.py` | Like-for-like comparison, near misses, weak baselines |
| `tests/test_ffuf_bodies.py` | Body capture: evidence, limits, damage, interruption |
| `tests/test_ffuf_matrix.py` | Real ffuf against 15 labelled localhost sites, `-ac` on and off |
| `tests/test_ffuf_adapter.py`, `test_ffuf_pipeline.py`, `test_ffuf_runner.py`, `test_ffuf_live.py` | Ingestion, wiring, commands |

`pytest tests/test_ffuf_matrix.py -s` prints false positives and false negatives
per lab. The labs are synthetic: they pin down behaviour and say nothing about
accuracy on real sites. Tests that need ffuf are skipped without it.

## Remaining Limitations

1. **Pages that share only a title:** if every page, real or not, has one title
   and unrelated text, nonexistent paths stay `inconclusive`.
2. **`-ac` hides real endpoints:** ffuf's own calibration can drop a genuine
   endpoint whose size matches an error page. ReconX never sees those.
3. **Fast targets with large pages:** bodies are analysed at roughly 10 MB/s.
   Beyond that, bodies are dropped at the disk limit and judged by size.
4. **Blanket denials:** a restricted endpoint that returns the same page as
   every nonexistent path cannot be told apart and is rejected.
5. **Imports:** a file imported later has no baseline or bodies, so its 2xx
   and 3xx results are `inconclusive`.
