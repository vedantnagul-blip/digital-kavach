# Phase 2 — Acquisition, immutable snapshots and provenance policy

## 1. Approval before network access

A collection job MUST refuse to download a source unless the registry record includes:

- stable source ID and authoritative publisher URL;
- exact source revision/version or feed endpoint;
- checked-at timestamp and evidence URL for the current terms;
- licence/terms identifier and the exact permitted purpose;
- redistribution, commercial-use, model-training and retention decisions;
- privacy/PII and security review status;
- reviewer/approver and approval date;
- explicit acquisition state `approved`.

A generic `public`, `open`, `research`, `free`, or `non-commercial` field is not an approval. A source with any unknown mandatory permission is quarantined.

## 2. Immutable acquisition

For every approved acquisition:

1. Download to a unique staging path; never overwrite a prior snapshot.
2. Enforce HTTPS, allowlisted publisher hosts, redirect-host revalidation, timeouts, retry caps, compressed and expanded size limits, and archive path-traversal protection.
3. Record exact requested URL, final URL, HTTP status, response content type, publisher revision/ETag/Last-Modified when available, acquisition timestamp (UTC), collector version, source registry revision, and operator.
4. Validate the archive/file format before promotion. Reject HTML error pages masquerading as CSV/ZIP, malformed archives, unexpected file counts, suspicious path entries and decompression bombs.
5. Compute SHA-256 over the exact downloaded bytes before extraction. Verify a publisher checksum/signature if supplied. A locally computed hash proves byte identity after acquisition; it does not prove publisher authenticity.
6. Atomically promote the bytes to a content-addressed or timestamped immutable path. Do not edit, normalize, or rewrite raw bytes.
7. Store derived/extracted files in a separate processed area, with parent snapshot SHA-256 and transformation version.
8. Record every failed, denied, skipped and disabled acquisition. Never convert a failure into a successful zero-row snapshot.

Raw data should remain outside Git unless the source licence, privacy review, security review and repository exposure model explicitly permit redistribution. Prefer encrypted local/object storage with access control and retention expiry. Commit manifests and small schema metadata, not message corpora.

## 3. Required acquisition manifest

The JSON schema in `schemas/acquisition_manifest.schema.json` is normative. Each acquisition manifest must include:

- schema version and immutable acquisition ID;
- source ID, publisher, source URL, final URL and source revision;
- terms URL, licence identifier, terms checked timestamp, approved purpose and approval reference;
- acquired timestamp, collector version, operator, HTTP metadata;
- raw relative path, byte size, SHA-256, media type and format;
- publisher signature/checksum result, archive validation result;
- record count after parsing (not guessed from catalogue page);
- original label vocabulary and source label semantics;
- retention class and deletion/review date;
- status and any warnings/quarantine reason.

A manifest for a live feed is one snapshot only. Record feed observation time and do not imply historical completeness.

## 4. Row-level provenance

The schema in `schemas/row_provenance.schema.json` is the minimum row-level lineage contract. Every derived row must be traceable to:

- source ID and acquisition ID;
- raw snapshot SHA-256;
- source-native record ID or immutable record locator;
- source-native label and normalized label (separate fields);
- label mapping version and rationale;
- source-native event/observation time, if supplied;
- collection time and transformation pipeline version;
- duplicate group, campaign/domain/template groups where applicable;
- human-review status and confidence.

If a source has no stable row ID, use a deterministic locator such as `archive_member_path + source_row_number` and store a hash of the original row bytes. Never claim that a derived row has provenance if only a filename or aggregate report is known.

## 5. Label preservation

Keep `original_label` byte-for-byte or as an exact source string. Map it into a separate controlled vocabulary:

- `phishing_url`
- `malware_distribution_url`
- `spam_message`
- `scam_message`
- `safe_message`
- `benign_url_control_unverified`
- `suspicious_unverified`
- `unknown`

These labels are not interchangeable. In particular:
- `spam_message` is not automatically `scam_message`;
- malware distribution is not automatically phishing;
- a feed's absence is not `safe`;
- Tranco popularity is not a verified safe label;
- public advisory narrative is not an observed message;
- synthetic examples must keep `origin=synthetic`.

Mappings must be versioned, unit-tested and reviewed. Ambiguous or conflicting labels go to quarantine, not majority vote.

## 6. Retention, privacy and security

- Minimize personal data before human review; pseudonymize reviewer IDs.
- Never store private user messages, phone numbers, account identifiers, OTPs, credentials or payment data in a training corpus without a separately approved lawful basis and explicit governance.
- Do not open or execute collected URLs, attachments, scripts or payloads during dataset ingestion.
- Store raw suspicious URLs as inert strings; defang them in reports and review interfaces.
- Malware samples and attachments are out of scope for this phase.
- Define retention and deletion requirements per source. A source withdrawal, terms change, privacy request or discovered rights defect triggers quarantine and impact assessment for all derived artifacts.
- Maintain access logs for raw corpora and protected test data.

## 7. Manifest lifecycle

`pending_review` -> `approved_for_acquisition` -> `acquired_unvalidated` -> `validated` -> `accepted_for_research` -> `accepted_for_training` (only after independent approval).

Any stage can transition to `quarantined` or `rejected`. Training acceptance is purpose-specific and does not imply redistribution permission. Never mark a source accepted merely because a downloader returned HTTP 200.
