# SMS campaign and near-duplicate leakage review protocol

The UCI SMS Spam Collection has publisher labels ham and spam, but no reliable publisher campaign/template identifiers. Exact normalized-message grouping does not prove campaign independence.

## Required analysis
- Preserve raw snapshot SHA-256 and source row locators.
- Generate deterministic exact-normalized groups.
- Generate candidate near-duplicate pairs using token and character-shingle similarity.
- Extract shared URL hosts, phone/sender hints only where present and permitted; store hashes or redacted forms in reviewer exports.
- Record candidate-generation algorithm, version, thresholds, candidate cap and deterministic ordering.
- Do not automatically merge candidate pairs or call them the same campaign.
- Check confirmed groups against train/validation/protected-test assignments.
- Quarantine unresolved cross-partition groups before any training/evaluation use.

An independent reviewer must decide SAME_TEMPLATE_OR_CAMPAIGN, RELATED_BUT_DISTINCT, UNRELATED or INDETERMINATE and record rationale/confidence. Similarity is a triage signal, not proof.

Source-native campaign, sender, event-time and template identifiers are unavailable or incomplete. No text-only method proves full campaign independence. Preserve this limitation even after candidate review.
