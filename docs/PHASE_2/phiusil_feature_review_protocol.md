# PhiUSIIL URL-only feature review protocol

The intended production scanner may receive only a URL string. It must not use HTML, DOM, browser state, page content, DNS, HTTP, TLS, hosting metadata, WHOIS, external reputation or publisher-population priors unless a separately approved inference contract explicitly provides those inputs.

Review all 56 source columns: source definition, collection procedure, whether the value can be recomputed from a URL string, deterministic parser behavior, offline availability, leakage risk, class-specific collection bias and parity with production inference.

Use exactly these classifications: URL_ONLY, DNS_DEPENDENT, NETWORK_DEPENDENT, HTML_OR_DOM_DEPENDENT, EXTERNAL_METADATA_DEPENDENT, LABEL_OR_TARGET_LEAKAGE_RISK, UNKNOWN_OR_UNVERIFIED.

A lexical/host candidate remains unapproved until an independent reviewer verifies publisher calculation and the production extractor reproduces it. The default production allowlist is empty.

Acceptance requires a 56-column inventory tied to the immutable source SHA-256, excluded-feature register, extraction implementation, train/inference schema parity tests and a signed independent decision approving the exact allowlist version/hash. This protocol alone approves no features.
