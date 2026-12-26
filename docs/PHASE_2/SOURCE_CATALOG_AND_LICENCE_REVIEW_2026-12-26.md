# Phase 2 — Source catalog and licence review

**Review date:** 2026-12-26  
**Purpose:** research and disposition, not legal advice. Verify the linked live terms again immediately before any acquisition or deployment. A licence covering a page, software repository, or API does not necessarily cover the underlying dataset, message contents, database rights, personal data, or derivative use.

## Disposition vocabulary

- **APPROVED_FOR_CONTROLLED_ACQUISITION** — publisher identity, dataset scope, and an explicit licence are evidenced for the stated purpose; attribution and other conditions remain mandatory.
- **CONDITIONAL** — some use may be permitted, but an additional current terms, API, privacy, or purpose check is required before acquisition.
- **QUARANTINE** — do not acquire, retain, train on, or distribute until the stated blocker is resolved in writing or from an authoritative source.
- **REFERENCE_ONLY** — useful for fraud taxonomy and reviewer education; not a labelled training dataset.
- **NOT_GROUND_TRUTH** — a control or reputation feed with no safe/benign label.

## Reviewed sources

| Source | Authenticity / labels | Licence and use finding | Quality / representativeness | Disposition |
|---|---|---|---|---|
| PhiUSIIL Phishing URL (UCI #967) | Official UCI record; 235,795 rows; label 1 legitimate, 0 phishing. | UCI record explicitly states CC BY 4.0. Attribute Prasad & Chandra (2024), UCI record and DOI; preserve licence and change notices. | 2024 static URL+webpage feature corpus. Features derived from page HTML are not necessarily available to an offline URL-only detector. Repository's earlier audit identified class-collection artefacts and severe feature leakage; raw URL-only feature subset must be rebuilt and re-audited. No observation timestamp means no true temporal split. | APPROVED_FOR_CONTROLLED_ACQUISITION for URL research/training, subject to raw snapshot, attribution, feature provenance and independent evaluation. |
| UCI SMS Spam Collection (#228) | Official UCI record; 5,574 messages; ham/spam labels. | UCI record explicitly states CC BY 4.0. Attribute Almeida & Hidalgo (2011), DOI 10.24432/C5CC84. | Historical (~2011), mostly English, non-Indian SMS spam. Spam is not equivalent to phishing, smishing, financial fraud or scam. Do not relabel ham as safe in all contexts. | APPROVED_FOR_CONTROLLED_ACQUISITION as an English spam baseline only; never as Indian-fraud ground truth. |
| Nazario phishing corpus | Maintainer-hosted corpus and README; maintainer states hand-classified personal-inbox messages and CC BY 4.0. | Corpus README explicitly states CC BY 4.0 and attribution; this is stronger evidence than assuming a code licence. However, CC BY does not itself grant privacy/personality rights for third-party email content. | Personal inbox is not exhaustive; author states hand classification can contain errors. Earlier files are anonymized; later ones are not. Email addresses, names, domains and other personal data may remain. | CONDITIONAL: do not bulk acquire until a privacy/PII minimization plan, allowed retention, and sample inspection are approved. |
| PhishTank | Cisco Talos-operated community phishing service. Feed fields include verified/online status; those are snapshot-specific signals. | Current terms page points to Cisco EULA; page also displays archived terms. Archived text says defined API “Data” can be used commercially without charge, but distinguishes other “Content” and restricts copying/distribution. Do not rely on archived terms as current permission. Obtain current EULA/API terms interpretation for snapshot retention, training, and derived models. | Only reported/community-reviewed phishing URLs; verified+online is not universal truth; absence is not safe. Feed is dynamic. | CONDITIONAL: use only after current Cisco EULA and feed terms are checked for the exact intended collection, retention, training and redistribution. |
| OpenPhish Community Feed | Publisher describes automated phishing intelligence; community feed has no per-row human verification. | Current OpenPhish terms allow academic, independent or personal research only where it does not support an organization's business operations. Terms prohibit commercial security operations, detection, enrichment, product development, automation and customer protection without prior written consent; redistribution/derivatives also restricted. | Feed entries are suspicious signals, not adjudicated ground truth. Small, time-sensitive sample. | QUARANTINE for Digital Kavach product development, training and detection until explicit written permission covers those purposes. Do not assume a non-commercial flag alone makes product use permitted. |
| URLhaus | Official abuse.ch/Spamhaus malware URL intelligence; malware distribution is not phishing by definition. | Requires an Auth-Key. Terms are tiered and may restrict commercial use; the existing repository review also flags prior written permission for AI/ML training. Re-check the current official terms and obtain written permission for training before use. | Malware payload distribution URLs; legitimate compromised sites may appear. Cannot be merged into phishing labels. | QUARANTINE; no keyless scraping, no download and no model training without explicit purpose-specific permission. |
| Tranco top domains | Publisher ranking list, not a security verdict. | Combined list licence is not clearly established from the reviewed page; constituent rankings can carry mixed terms. Resolve commercial redistribution and derived-dataset rights before copying substantial lists. | Popularity ranking is not benign ground truth; malicious domains can be popular or compromised; India coverage may be biased. | NOT_GROUND_TRUTH; conditional control use only after terms review. Never label as safe solely because it appears in Tranco. |
| Enron email corpus | CMU page describes ~0.5M emails from ~150 Enron users; originally released during FERC investigation; redactions were made after employee requests. | CMU page provides research context and privacy caution but no clear dataset licence granting broad redistribution/training rights. | Real corporate correspondence, not a phishing/spam-labelled dataset. Privacy and historical-context risks; no spam labels. | QUARANTINE for acquisition/training until rights and privacy basis are established. Not a scam-labelled dataset. |
| SpamAssassin public corpus | Official Apache SpamAssassin public-corpus archive exists with ham/spam folders and dated tarballs. | Apache Software License for SpamAssassin software does not automatically license third-party email corpus contents. No explicit dataset-level grant was established in this review. | Historical email spam/ham, old campaign distribution, not Indian fraud. Message bodies may contain third-party personal data. | QUARANTINE pending corpus-specific rights and privacy review. Do not infer the corpus is Apache-licensed from the project LICENSE. |
| I4C / NCRP public advisories | Official government portal publishes advisories, e.g. digital-arrest advisory. | Public availability does not establish an open data licence or permission to republish full text. Record citation and minimal factual extraction; review reuse terms. | Narrative modus-operandi descriptions, not per-message labelled examples and not a public complaint API. | REFERENCE_ONLY. Use for taxonomy, scenario design and reviewer guidance, not labelled rows. |
| CERT-In advisories | Official technical/security advisories. | Reuse and redistribution terms need source-specific verification. | Vulnerability and threat guidance, not message-level fraud labels. | REFERENCE_ONLY. |
| RBI cautions / directions | Official RBI public caution pages and regulatory notifications. | Attribution and reuse rights require review before reproducing documents or extracting substantial text. | Policy, customer-safety and threat-pattern guidance, not a labelled message corpus. | REFERENCE_ONLY. |
| NPCI fraud-awareness guidance | Official NPCI fraud-awareness page describes fake cashback links, QR-code and social-engineering patterns. | Public guidance is not an open labelled dataset; reuse terms for bulk copying require review. | Good Indian UPI scam taxonomy source; no row-level message labels. | REFERENCE_ONLY. |
| CyberDost social posts | Official awareness channel identity, but social-platform access and content terms apply. | Platform terms and rights in individual posts/images are not a blanket dataset licence. | Awareness content, not incident-level verified labels. | REFERENCE_ONLY; no scraping or bulk reuse without permission. |
| Project-authored Indian synthetic messages | Authored by Digital Kavach; explicitly tagged synthetic. | Project-owned content; retain provenance and authorship. | Useful for unit tests, stress tests and coverage; can encode author assumptions and template artefacts. | APPROVED_FOR_SYNTHETIC_TESTING_ONLY; exclude from real-world accuracy claims and independent validation. |

## Indian-specific source findings

1. I4C/NCRP advisory pages provide real Indian fraud modus-operandi descriptions, but they are narrative advisories, not a machine-readable complaint dataset. Do not describe public complaint statistics, advisory PDFs or news reports as labelled scam messages.
2. The I4C digital-arrest advisory describes impersonation, intimidation, digital confinement and monetary extortion. It is useful for taxonomy and reviewer training, not a labelled example row unless a separately licensed original message corpus is found.
3. NPCI's fraud-awareness material documents Indian payment fraud patterns including fake cashback links and QR-code misuse. Use it as taxonomy evidence only.
4. RBI's public cautions and digital-payment security guidance can support policy/context review, but do not turn regulatory prose into synthetic "real cases".
5. No Indian-language source in this review has yet passed both (a) dataset-level rights/processing review and (b) row-level authentic label/provenance verification. The Indian-language real-data gap remains OPEN.

## Source URLs and evidence

- PhiUSIIL UCI record: https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset
- UCI SMS Spam Collection: https://archive.ics.uci.edu/dataset/228/sms-spam-collection
- Nazario corpus index: https://www.monkey.org/~jose/phishing/
- Nazario README: https://www.monkey.org/~jose/phishing/README.txt
- Nazario licence file: https://www.monkey.org/~jose/phishing/LICENSE.txt
- PhishTank current terms page (links to current Cisco EULA and displays archived terms): https://phishtank.org/terms.php
- PhishTank FAQ: https://phishtank.org/faq.php
- OpenPhish terms: https://www.openphish.com/terms.html
- URLhaus terms/API: https://urlhaus.abuse.ch/api/ and https://urlhaus.abuse.ch/about/
- Tranco: https://tranco-list.eu/
- Enron corpus maintainer page: https://www.cs.cmu.edu/~enron/
- SpamAssassin public corpus: https://spamassassin.apache.org/old/publiccorpus/
- SpamAssassin software licence (not corpus licence): https://github.com/apache/spamassassin/blob/trunk/LICENSE
- I4C advisories: https://cybercrime.gov.in/Webform/Advisory.aspx
- I4C digital-arrest advisory: https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf
- RBI cautions: https://rbi.org.in/Scripts/RBICautions.aspx
- NPCI fraud awareness: https://www.npci.org.in/fraud-awareness
- CERT-In: https://www.cert-in.org.in/
- CyberDost: https://x.com/CyberDost

## Current source acceptance summary

- Approved for controlled acquisition: 2 sources (PhiUSIIL, UCI SMS), each for a narrow documented purpose.
- Conditional: 2 sources (Nazario, PhishTank).
- Quarantined: 4 sources (OpenPhish, URLhaus, Enron, SpamAssassin corpus).
- Reference only: 4 government/awareness sources (I4C, CERT-In, RBI, NPCI) plus CyberDost.
- Not ground truth: Tranco.
- Synthetic testing only: project-authored corpus.

**No dataset acquisition is performed by this source review.** The source approval is not an approval to commit raw corpora to Git.
