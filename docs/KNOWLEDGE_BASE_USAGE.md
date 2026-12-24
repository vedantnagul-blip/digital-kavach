# Digital Kavach — Knowledge-Base Usage Audit

**Baseline:** `main` commit `e208071bdea3fdccc126dbd025a5c61b8f1d3115`.

## Summary

The five JSON files do not all have the same role. Two are used by runtime detection directly, one is a provenance snapshot, one is a curated positive-domain register, and one is a taxonomy/reference catalogue.

| File | Count | Loaded during scan? | Consumer | Detection/ML effect |
|---|---:|---|---|---|
| `knowledge_base/indian_scam_patterns.json` | 20 patterns; 16 indicator definitions; 594 embedded imported rules | Yes | `features.text_features.load_kb` → `ScamPatternEngine` | Message phrase indicators, pattern conditions, imported rule matches and risk signals |
| `knowledge_base/imported_rules_v5_original.json` | 594 rules; 10 families | No direct runtime load found | Provenance/source snapshot | No independent runtime effect; exact same rule payload is embedded in the main KB |
| `knowledge_base/brand_domains.json` | 29 unique domain records; 11 candidate_unreviewed | Yes | `ThreatIndex.load` → `BrandImpersonationDetector` | Official domain comparisons, aliases and brand lookalike signals |
| `knowledge_base/verified_domains.json` | 18 unique domain records | Yes | `ThreatIndex.load` → `DomainDetector` | Positive curated-domain evidence / bounded negative risk contribution |
| `knowledge_base/scam_taxonomy.json` | 20 categories | No scan-time consumer found | Build/report/reference paths | Category descriptions only; not a rule engine or supervised label dataset |

## 1. indian_scam_patterns.json

**Runtime status:** Active.

**Structure observed**
- `patterns`: 20 structured scam-behaviour patterns.
- `indicator_library`: 16 behavioural indicator definitions.
- `imported_rules`: 594 imported rules.
- Metadata and usage notes.

**Execution path**
1. `features.text_features.load_kb()` reads this file.
2. `ScamPatternEngine.__init__()` stores the KB.
3. `ScamPatternEngine.analyse()` calls `pattern_hits()`, `match_imported_rules()`, `match_indicators()`, and `legitimate_guards()`.
4. `MessageDetector` converts qualifying matches into detection signals.
5. `RiskEngine` aggregates those signals into message-content risk.

**Actual techniques**
- Normalized phrase/keyword indicator matching.
- Clause-aware negation checks.
- Required indicator/group matching.
- Excluded indicator/group conditions.
- Pattern confidence/risk-level mapping.
- Imported regex, proximity, URL-domain, UPI and structure rules.
- Family-level aggregation and bounded imported-rule contribution.
- Legitimate-context negative scoring.

**Important interpretation**
- A single common word is not intended to be sufficient; the structured patterns require multi-indicator and multi-group evidence.
- Imported rule weights are evidence strengths, not verdict severities.
- The imported rule family contribution is aggregated and capped; each matching template is not independently added at full source weight.

## 2. imported_rules_v5_original.json

**Runtime status:** No direct runtime loader found.

This file preserves the original imported rules snapshot. Runtime detection reads the embedded `imported_rules` array inside `indian_scam_patterns.json`. It is not executed as a second rule engine.

**Parity check performed**
- Original snapshot rules: 594.
- Embedded runtime rules: 594.
- Unique IDs in original: 594.
- Unique IDs embedded: 594.
- Same ID order: yes.
- Serialized rule payloads exactly equal: yes.
- Duplicate rule IDs: none found.
- Duplicate rule signatures (family/type/pattern/secondary pattern/proximity/flags): none found.

**Recommendation:** Keep the original file as an audit/provenance source. Do not load it a second time at runtime unless a deliberate architecture change also handles duplicate scoring and tests parity.

## 3. brand_domains.json

**Runtime status:** Active.

**Observed data**
- 29 unique domain records.
- 11 records marked `candidate_unreviewed`.
- Remaining records include curated official references.
- Records may include brand, category, source, aliases, verification status and supporting metadata.

**Execution path**
1. `database.repository.ThreatIndex.load()` loads records into `official_domains`.
2. `DomainDetector` constructs `BrandImpersonationDetector` using those records.
3. `BrandImpersonationDetector.analyse()` calls `features.domain_features.analyse_brand()`.
4. Matching logic compares hostname labels to official registered-domain tokens and curated aliases.

**Actual techniques**
- Exact official host/registered-domain matching.
- Hostname-label tokenization.
- Confusable/homoglyph folding.
- Bounded Levenshtein edit distance.
- Deceptive subdomain detection.
- Brand-plus-lure keyword combinations.
- Punycode evidence.
- Alias matching for curated records.

**Safeguards**
- Brand names in URL paths are not treated as domain impersonation.
- Exact official-domain matches override incidental lookalike matches.
- Unreviewed candidate records are not treated as reviewed official references by the brand matching logic.

**Recommendation:** Maintain a review date, source evidence, expiration/recheck policy and an explicit review workflow for candidate records. Never silently upgrade candidate entries to official.

## 4. verified_domains.json

**Runtime status:** Active.

**Observed data**
- 18 unique records.
- All 18 domains overlap with the brand-domain file.
- File warning states that the list is curated and not exhaustive; an unlisted domain is not automatically suspicious.

**Execution path**
1. `ThreatIndex.load()` loads registered domain strings into `verified_domains`.
2. `DomainDetector` checks registered-domain membership and emits a bounded `verified_domain` signal.
3. Risk aggregation treats this as positive evidence, not an unconditional SAFE verdict.

**Important interpretation**
- This is a curated positive reference register, not a complete allowlist.
- Absence from the list is not negative evidence.
- A listed official domain is not proof that every message or request containing it is benign.

## 5. scam_taxonomy.json

**Runtime status:** No scan-time runtime consumer found.

**Observed data**
- 20 scam categories, each with a name and description.
- The file describes categories such as banking fraud, UPI fraud, QR fraud, fake KYC, digital arrest, courier scams, government impersonation and others.

**Actual role**
- Reference vocabulary for reporting and knowledge-base construction.
- Not a message keyword blocklist.
- Not a set of labelled training rows.
- Not an independent detector.
- Not a source of verified fraud labels by itself.

**Recommendation:** Keep it as a taxonomy. If categories are later used for supervised multi-class learning, create individually reviewed examples with explicit labels, provenance and a held-out evaluation design.

## 6. Runtime and training boundary

| Source | Runtime scan | Training | Meaning |
|---|---|---|---|
| Main pattern KB | Yes | No direct supervised training use established | Rules and behavioural indicators |
| Original imported rules snapshot | No direct load | No direct supervised training use established | Provenance copy |
| Brand domains | Yes | Brand model training reads official-domain references to generate/construct brand examples | Curated domain evidence; not ground truth for arbitrary domains |
| Verified domains | Yes | May inform domain/control feature logic only where explicitly coded | Positive references; not exhaustive |
| Scam taxonomy | No scan-time use | Not used as labelled examples | Category reference |

The trainer reads labelled CSV datasets for message and URL models. Do not transform rule definitions or taxonomy category descriptions into ground-truth labelled samples without a separate reviewed weak-labeling design.

## 7. Maintenance controls recommended

1. Add a test asserting exact parity between the 594-rule snapshot and embedded runtime array.
2. Validate JSON schemas before the app starts; malformed KB should produce a clear health-check failure.
3. Add duplicate domain and duplicate alias checks across brand/verified registers.
4. Record a review/expiry date for each official-domain record and surface stale entries.
5. Keep candidate/unreviewed records distinct from curated official records.
6. Track which patterns and indicators actually fire on a reviewed regression corpus; unused records should be reviewed, not automatically deleted.
7. Do not use Tranco rank as proof of ownership or safety.
8. Never upgrade automated feed records or advisory prose to verified phishing labels without the publisher's explicit verification semantics and provenance.
