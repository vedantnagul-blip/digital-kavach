# Phase 4 — Detection Engine Integration and Reliability

## Objective

Phase 4 hardens the boundary between the public scan API, the individual
detectors, and the central risk aggregator. It does not replace the Phase 3
training/evaluation controls or promote model scores into verified evidence.

## Changes

### 1. Consistent input routing

- Explicit `url`, `message`, and `qr` modes remain available.
- Auto mode recognises HTTP/HTTPS URLs, `www.` links, UPI payment intents,
  and bare domain/path payloads.
- QR routing is case-insensitive for URL schemes.
- A plain-text QR payload continues through message analysis.
- Unknown input types raise `ValueError` rather than silently falling back
  to message scanning.

### 2. Single-count model evidence

- Message-model scores remain available in detector details for diagnostics.
- A model score contributes to risk only through the explicit ML signal emitted
  by the detector's configured threshold.
- The aggregator no longer adds the raw score on top of that signal. This
  prevents the same model output from being counted twice and prevents a
  diagnostic score from affecting risk when no signal was emitted.
- Model scores are not described as calibrated probabilities or proof of fraud.

### 3. Evidence separation preserved

The central result continues to report separate dimensions for message content,
domain reputation, sender authenticity, and verified threat intelligence.
Sender authenticity remains informational and does not raise the risk score.
URL-level threat evidence is not promoted to a whole-domain verdict unless the
intelligence record explicitly identifies a domain.

### 4. Regression coverage and CI

Phase 4 adds tests for:
- diagnostic-only message ML scores;
- exactly-once counting of an emitted message ML signal;
- uppercase URL schemes in QR payloads;
- bare-domain routing in QR and auto modes;
- plain-text QR routing;
- rejection of unsupported scan input types.

The GitHub Actions workflow now runs on pushes to `phase-4/**` as well as
the existing branch patterns. The full available suite remains the CI gate.

## Safety and limitations

- Scanning remains offline: it does not visit URLs, follow redirects, resolve
  DNS, or fetch page content.
- A `SAFE` verdict means no configured indicators were found; it is not a
  guarantee that a link or message is legitimate.
- The ML models remain auxiliary signals. Synthetic Indian-language and
  brand-lookalike examples do not establish real-world detection accuracy.
- QR payload analysis is text/deep-link analysis. It is not image decoding.
- Real-world performance still requires independent, legally usable,
  human-labelled evaluation data and an untouched representative holdout.

## Completion criteria

Phase 4 is complete only after the new regression tests and the full CI matrix
pass. A GitHub branch or a successful commit alone is not evidence that the
phase has passed its test gate.
