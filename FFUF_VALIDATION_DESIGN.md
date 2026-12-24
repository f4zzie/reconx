# FFUF Validation Design

**Category:** FFUF directory enumeration validation
**Project:** ReconX
**Status:** Implemented
**Date:** 2026-12-24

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
| `valid_discovery` | HTTP 200, does not match baseline | Yes | No |
| `probable_discovery` | HTTP 3xx redirect, not resembling baseline | Yes | No |
| `hard_404` | HTTP 404 Not Found | No | Yes |
| `probable_soft_404` | HTTP 2xx matching error baseline (body/title/shape) | No | Yes |
| `probable_wildcard` | Same content for all paths (zero-variance baseline) | No | Yes |
| `auth_restricted` | HTTP 401/403 — requires authentication | Yes | No |
| `inconclusive` | Insufficient evidence for soft-404 analysis | Yes | No |

### Design Principle: No False Negatives on Ambiguous Evidence

When evidence is insufficient to classify a response as a soft 404 or wildcard
(e.g. ordinary ffuf JSON without a `body` field), the observation is reported
as `inconclusive` and **preserved** as an endpoint-worthy candidate. This
prevents suppressing genuine endpoints due to incomplete data.

## Baseline Profile

### Construction

`_build_ffuf_baseline(url)` probes 6 random nonexistent paths on the target
origin:

```
/reconx-null-{session_seed}-{index}-{random}
```

Each probe:
- Sends a GET request with a custom User-Agent
- Tolerates connection failures (reduces sample count, doesn't crash)
- Builds an `HttpFingerprint` (status, length, words, lines, title, body_sha256)

### BaselineProfile Fields

| Field | Description |
|-------|-------------|
| `sample_count` | Number of successful probes |
| `median_length` | Median response body length |
| `median_words` | Median word count |
| `median_lines` | Median line count |
| `min_length` / `max_length` | Length range |
| `statuses` | Set of observed status codes |
| `titles` | Set of extracted HTML titles |
| `body_hashes` | Set of SHA-256 body hashes |
| `sample_urls` | List of probed URLs |
| `length_variance_ratio` | (max - min) / median (0 = identical, None if < 2 samples) |

### Baseline Matching

A fingerprint is compared against the baseline in three tiers:

1. **Strong — body hash match:** `body_sha256` in `baseline.body_hashes`
   → Byte-identical content to a baseline response.

2. **Strong — title match:** `title` in `baseline.titles`
   → Same HTML `<title>` as a baseline error page. Catches dynamic soft 404s
   whose body embeds request-specific content but keeps a static error title.
   Length is NOT gated for title matches (dynamic bodies vary in size).

3. **Weak — shape match:** length, words, and lines all within ratio windows
   of baseline medians → Size overlaps but content/title differs. Results in
   `inconclusive` (preserved), not suppression.

### Wildcard Detection

When `length_variance_ratio <= 0.10` (near-zero variance), the baseline itself
is wildcard behavior. A matching response is classified as `probable_wildcard`
ONLY if its `body_sha256` is in `baseline.body_hashes` (identical content).
Same title + different body = `probable_soft_404`, not wildcard.

## Classification Flow

```
┌─────────────────────────────────────────────────────────────┐
│ Input: ffuf record (status, url, length, words, lines, ...) │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │ status == 404?  │──────────────→ hard_404 (suppressed)
                    └─────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │ status in 401,403? │───→ auth_restricted (preserved)
                    └─────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │ baseline present? │──No──→ inconclusive (preserved)
                    └─────────────────┘
                              │ Yes
                              ▼
                    ┌─────────────────┐
                    │ baseline match? │──No──→ valid_discovery / probable_discovery
                    └─────────────────┘  (200 → valid, 3xx → probable, else inconclusive)
                              │ Yes
                              ▼
                    ┌─────────────────┐
                    │ wildcard? (zero var + body match) │─Yes→ probable_wildcard (suppressed)
                    └─────────────────┘
                              │ No
                              ▼
                    ┌─────────────────┐
                    │ strong match? (body or title) │─Yes→ probable_soft_404 (suppressed)
                    └─────────────────┘
                              │ No
                              ▼
                    ┌─────────────────┐
                    │ weak match? (shape only) │─Yes→ inconclusive (preserved)
                    └─────────────────┘
                              │ No
                              ▼
                    valid_discovery / probable_discovery
```

## Emission Rules

### Adapter (`reconx/adapters/ffuf_adapter.py`)

For every ffuf record:

1. **Always** emit a `Host` asset (cheap, useful for graph context)
2. **If false positive** (hard_404, probable_soft_404, probable_wildcard):
   - Host only; no `Endpoint`, no `Finding`; return count = 1
3. **If endpoint worthy** (valid_discovery, probable_discovery, auth_restricted, inconclusive):
   - Emit `Endpoint` asset with raw ffuf record on evidence
   - Emit `Finding` with tier:
     - `validated` (VALID_DISCOVERY, 200-399)
     - `probable` (PROBABLE_DISCOVERY, 200-399)
     - `raw` (AUTH_RESTRICTED, 401/403)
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

## ffuf Flags Used

| Flag | Purpose |
|------|---------|
| `-ac` | Auto-calibrate against responses (reduces static soft-404/wildcard) |
| `-ach` | Per-host calibration (vhost enumeration) |
| `-fc 404` | Filter out 404 responses (ffuf side) |
| `-mc 200,201,204,301,302,307,308,401,403,405,500` | Match codes of interest (includes auth codes) |
| `-o` / `-of json` | JSON output for parsing |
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

| Test File | Tests | Focus |
|-----------|-------|-------|
| `tests/test_ffuf_classification.py` | 20 | Classification labels, baseline, fingerprinting |
| `tests/test_ffuf_runner.py` | 11 | Command construction, output path, wordlist |
| `tests/test_ffuf_adapter.py` | 14 | JSON/CSV ingestion, gated emission, baseline wiring |
| `tests/test_ffuf_pipeline.py` | 17 | Baseline building, classification, `--no-ffuf`, `--wordlist`, CLI propagation |

**Total: 62 new tests** (117 total, all passing)

## Remaining Limitations

1. **Body capture deferred:** Ordinary ffuf JSON lacks a `body` field. The `-od`
   option stores raw request/response under opaque hash filenames without JSON
   linkage. Body-dependent soft-404 detection is not possible for ordinary
   output. Title/length/shape matching is used instead.

2. **Dynamic soft 404s with unique titles:** If a dynamic soft 404 changes both
   body AND title per request, title matching won't catch it. Shape matching
   may yield `inconclusive` (preserved, not suppressed) — intentional false
   positive bias.

3. **Baseline requires network:** Unreachable targets produce empty baselines,
   falling back to status-code heuristics.

4. **Pre-existing lint in pipeline.py:** E741, F541, E501, T201 issues exist in
   unmodified sections of pipeline.py and are outside this change's scope.
