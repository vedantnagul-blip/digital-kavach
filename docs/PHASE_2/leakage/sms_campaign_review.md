# SMS campaign and near-duplicate review

## Technical candidate report

- Source snapshot SHA-256: `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3`.
- Rows: 5,574.
- Exact normalized duplicate groups previously measured: 290.
- Near-duplicate candidate pairs at four-token-shingle Jaccard >= 0.72: 1,335.
- Cross-partition candidate pairs: 110.
- Candidate cap: 100,000.
- Candidate status: `PENDING_HUMAN_ADJUDICATION`.

The current algorithm only identifies candidates. It does not merge records, change labels, or assert campaign identity. See `sms_grouping_methodology.md` for exact normalization and limitations.

## Cross-partition risk

110 candidate pairs span different split partitions. This is a material review queue. Until adjudicated, the dataset must not be described as free of near-duplicate campaign leakage. The 110 candidates are not automatically leakage: similar wording can be generic or coincidental.

## Review package status

The candidate CSV uses SHA-256 pseudonymous record IDs and contains no raw message bodies. A separate access-controlled reviewer mapping to safely redacted source excerpts is still required for meaningful adjudication; the current public artifact is not that mapping. The review process must bind decisions to the exact candidate report and snapshot hashes.

## Human decision

**PENDING.** No independent reviewer adjudication has been supplied. No campaign groups are confirmed and no publisher labels are changed.
