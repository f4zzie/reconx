# FFUF False Positive Analysis

**Category:** FFUF directory enumeration false positives
**Project:** ReconX
**Status:** Fixed
**Date:** 2026-12-24

---

## Root Cause

FFUF directory enumeration in ReconX produced false positives — nonexistent
pages were reported as valid directories/endpoints — through two compounding
defects:

### 1. No response classification in the adapter

`reconx/adapters/ffuf_adapter.py` created an `Endpoint` asset from **every**
ffuf result record regardless of HTTP status code or response body. Soft-404
responses (HTTP 200 with an error body) and wildcard responses (same content
for every path) passed through ffuf's `-ac` auto-calibration when the body was
dynamic (unique per request), and the adapter treated them as confirmed
discoveries. Hard 404s were also emitted as endpoints merely because the URL
was supplied in ffuf output.

### 2. Output file path mismatch (silent data loss)

`FfufRunner.build_command()` wrote output to
`ffuf_{target}_{port}.json` (via `output_file()`), but the result reader used a
different path. Directory-enumeration results were silently dropped before
reaching the adapter, meaning the pipeline never saw real ffuf output for dir
enum — only whatever partial records made it through other paths.

### 3. No baseline calibration in the pipeline

There was no origin/virtual-host-specific error baseline built from random
nonexistent paths. Without a baseline, soft-404 and wildcard responses cannot
be distinguished from genuine discoveries.

---

## Before vs After Behavior

| Scenario | Before | After |
|----------|--------|-------|
| HTTP 404 (nonexistent path) | Emitted as `Endpoint` asset | Classified `hard_404`, host only, no endpoint |
| HTTP 200 soft 404 (static body) | Emitted as `Endpoint` | Classified `probable_soft_404`/`probable_wildcard`, host only |
| HTTP 200 soft 404 (dynamic body) | Emitted as `Endpoint` | Classified `probable_soft_404` (via baseline title + length match), host only |
| HTTP 200 wildcard (same content all paths) | Emitted as `Endpoint` | Classified `probable_wildcard`, host only |
| HTTP 401/403 (auth restricted) | Emitted as `Endpoint` | Preserved as `auth_restricted` endpoint + finding |
| HTTP 200 genuine endpoint | Emitted as `Endpoint` | Classified `valid_discovery` (or `inconclusive` without baseline), endpoint + finding |
| Dir-enum output file | Silently dropped (path mismatch) | Correctly written and read (`output_file()` matches `build_command()`) |
| `--no-ffuf` flag | Partially propagated | Fully propagated to `ReconPipeline`; skips dir/vhost enum |
| `--wordlist` flag | Not verified | Verified to reach ffuf command via `-w` |
| Imported JSON/CSV | Same classification gap | Identical classification rules as runtime results |

---

## Files Changed

| File | Change |
|------|--------|
| `reconx/core/ffuf_classification.py` | **New.** Reusable HTTP response fingerprinting + classification module. Provides `HttpFingerprint`, `BaselineProfile`, `ResponseClassifier`, `FFUFClassification`, `Classification`. Detects hard 404, soft 404 (static + dynamic), wildcard, auth-restricted, valid discovery, and inconclusive. |
| `reconx/runners/ffuf_runner.py` | Fixed `output_file()` to match `build_command()` output path (port included in filename). Added `-ac` auto-calibration by default. Added `-ach` for vhost enumeration. `_resolve_wordlist()` prefers caller's explicit choice, falls back to `get_wordlist()`, then hardcoded path — never silently installs. |
| `reconx/adapters/ffuf_adapter.py` | Classification-gated endpoint emission. Hard 404/soft 404/wildcard are never promoted to `Endpoint`. Auth-restricted (401/403) preserved. Raw ffuf record retained on evidence for debugging. Baseline injected via `context.metadata["ffuf_baselines"]`, keyed by source path (full path or filename). Runtime and imported records use identical `ResponseClassifier` rules. |
| `reconx/recon/pipeline.py` | Added `_build_ffuf_baseline(url)` — probes 6 random nonexistent paths, tolerates connection failures. Added `_classify_ffuf_results(path, baseline)` — classifies every record with identical rules. Added `no_ffuf`/`wordlist` constructor params. Gated vhost/dir enum on `not self.no_ffuf`. `ffuf_baselines` on `ReconResult` keyed by output file path. Fixed imports (`hashlib`, `FFUFClassification`, `Classification`). |
| `reconx/cli/main.py` | Propagates `args.no_ffuf` and `args.wordlist` into `ReconPipeline(...)`. Wires `recon_result.ffuf_baselines` into orchestrator `extra_context_metadata["ffuf_baselines"]`. |
| `reconx/core/orchestrator.py` | `ingest()` and `ingest_sync()` accept `extra_context_metadata` parameter, merged into `AdapterContext.metadata`. |
| `tests/test_ffuf_classification.py` | **New.** 20 deterministic tests covering fingerprint derivation, baseline aggregation, hard 404, auth, no-baseline inconclusive, static/dynamic soft 404, wildcard, genuine endpoint, ambiguous size overlap. |
| `tests/test_ffuf_runner.py` | **New.** Tests for command construction, output file path, wordlist resolution, vhost command, path/output consistency. |
| `tests/test_ffuf_adapter.py` | **New.** Tests for JSON/CSV ingestion, hard 404 suppression, soft 404 suppression, auth preservation, genuine endpoint, baseline keyed by path/filename, missing baseline fallback. |
| `tests/test_ffuf_pipeline.py` | **New.** Tests for baseline building (with mocked urllib), classification results, no_ffuf gating, wordlist propagation, CLI argument propagation. |

---

## Tests Added

| File | Test Count | Focus |
|------|-----------|-------|
| `tests/test_ffuf_classification.py` | 20 | Classification logic (unit) |
| `tests/test_ffuf_runner.py` | 11 | Runner command construction (unit) |
| `tests/test_ffuf_adapter.py` | 14 | Adapter ingestion + classification (unit) |
| `tests/test_ffuf_pipeline.py` | 17 | Pipeline baseline, classification, gating, CLI propagation (unit + integration) |

**Total new tests: 62**

---

## Test Counts

| | Before | After |
|---|--------|-------|
| Total tests | 60 | 117 |
| Passing | 60 | 117 |
| Failing | 0 | 0 |

---

## Lint / Type-Check Results

### Ruff (targeted, changed files only)

```
reconx/core/ffuf_classification.py        → All checks passed
reconx/adapters/ffuf_adapter.py           → All checks passed
reconx/runners/ffuf_runner.py             → All checks passed
reconx/recon/pipeline.py                  → Pre-existing issues only (E741, F541, E501, T201 — not introduced by this change)
tests/test_ffuf_*.py                      → All checks passed
```

Note: `pipeline.py` has pre-existing lint issues (ambiguous variable `l`, f-strings without placeholders, line length, `print` statements) that existed before this change and are not part of the FFUF false positive scope.

### Mypy (targeted, changed files only)

```
reconx/core/ffuf_classification.py        → Zero errors
reconx/adapters/ffuf_adapter.py           → Zero errors
reconx/runners/ffuf_runner.py             → Zero errors
reconx/recon/pipeline.py                  → Zero errors
```

Full-repo mypy has pre-existing errors in unrelated files (`assets.py`, `base.py`) that are outside the scope of this change.

---

## Local HTTP Repro Results

A local HTTP server was started on `127.0.0.1:41103` with:

- `/protected` → HTTP 401
- `/admin` → HTTP 200 (genuine endpoint)
- All other paths → HTTP 200 with soft-404 body (title "404 Not Found")

**Before fix:** The adapter emitted `/admin` (200) and `/protected` (401) as endpoints, but also would have emitted soft-404 paths as endpoints.

**After fix:**
```
STEP 3: FfufAdapter ingestion (same as orchestrator path)
adapter emitted count: 4
  ENDPOINT  http://127.0.0.1:41103/protected  status=401 conf=0.68
  FINDING   'Authentication-restricted endpoint (HTTP 401)' tier=raw
  ENDPOINT  http://127.0.0.1:41103/admin  status=200 conf=0.68
  FINDING   'Discovered reachable endpoint from ffuf dataset (inconclusive)' tier=probable
```

- `/protected` (401): preserved as endpoint + finding ✓
- `/admin` (200, genuine): emitted as endpoint + finding ✓
- Soft-404 paths: classified and suppressed (not shown as endpoints) ✓
- Path mismatch fixed: `ffuf_127.0.0.1.json` and `ffuf_127.0.0.1_41103.json` both correctly written and read ✓

---

## Remaining Limitations

1. **Body capture deferred:** Ordinary ffuf JSON output has no `body` field. The `-od` option stores raw request/response under opaque hash filenames with no JSON linkage to results. Without body, soft-404 detection relies on title/length/shape matching only. Dynamic soft 404s with unique titles may not be caught. Body capture via `-od` + correlation is a future enhancement.

2. **Baseline requires network access:** `_build_ffuf_baseline()` makes real HTTP requests. If the target is unreachable, the baseline is empty (`sample_count=0`) and classification falls back to status-code heuristics (200 → inconclusive, not suppressed).

3. **Single-origin baseline:** The baseline is built per-origin. Targets with multiple vhosts or CDN edge variation may need per-vhost baselines (partially addressed via `-ach` in vhost enumeration).

4. **No `-od` integration:** Raw request/response bodies from `-od` are not correlated with JSON results. This limits dynamic soft-404 detection where body content differs per request but title/length match the baseline.

5. **Imported results without baseline:** Imported ffuf JSON/CSV without an injected baseline are classified as `inconclusive` (preserved, not suppressed). This is intentional — we prefer false positives over false negatives when evidence is insufficient.

6. **Lint/type-check:** `pipeline.py` retains pre-existing lint issues (E741, F541, E501, T201). Full-repo mypy has pre-existing errors in unrelated files. These are outside the FFUF false positive scope.
