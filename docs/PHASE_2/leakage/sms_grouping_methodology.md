# SMS near-duplicate grouping methodology

## Snapshot and deterministic inputs

- Dataset: UCI SMS Spam Collection (`uci_sms_spam_228`).
- Snapshot SHA-256: `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3`.
- Source rows: 5,574.
- Candidate generator: `scripts/phase2_sms_near_duplicate.py`, version 1.0.0.
- Normalization: Unicode-preserving Python casefold followed by whitespace collapse; URL-like substrings replaced with `URLTOKEN`; phone-like substrings replaced with `NUMTOKEN`.
- Similarity: tokenization with `[a-z0-9]+`, four-token shingles, Jaccard similarity.
- Threshold: 0.72.
- Candidate cap: 100,000 generated pairs; exceeding the cap fails closed.
- Output: SHA-256 pseudonymous record identifiers, similarity, split names and review status only. No SMS bodies are emitted in the candidate report/CSV.
- Determinism: sorted postings and sorted candidate pairs; no random sampling in candidate generation.

## Actual baseline result from acquired snapshot

The previous successful acquisition/audit artifact (run 51984718885) produced 1,335 candidate pairs, of which 110 cross partition boundaries. Similarity scores ranged from 0.724138 to 1.0. These are triage candidates, not confirmed campaign links. The new PR workflow regenerates the report and blinded CSV from the same immutable snapshot and reruns tests.

## Limitations

- This implementation does not yet calculate independent character-level similarity.
- It does not separately group by URL reuse, phone reuse, sender identifier or template structure; URLs/phones are normalized to placeholders before shingling.
- The publisher corpus has no reliable sender/campaign/template IDs.
- Common phrases can create false positives; paraphrases, short messages and language variation can create false negatives.
- Similarity candidates do not prove common sender, campaign, intent or temporal relation.
- The public deterministic partition is reconstructable and must not be treated as a confidential holdout.

Human adjudication is mandatory before any candidate group is accepted as a campaign/template group.
