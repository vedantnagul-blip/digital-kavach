# 02 - Dataset comparison and source evaluation

All facts below were checked against the publisher's own pages on 2026-12-14. Unverified facts are labelled. Record counts for live feeds are measured per collection run.

| Source | Purpose | Format | Verified size | Labels | Licence / restriction | Update |
|---|---|---|---|---|---|---|
| PhiUSIIL Phishing URL (Website) | Phishing-URL model training (URL-string features only) | ZIP containing a single CSV (56 column | 235,795 (134,850 legitimate / 100,945 phishing)  | label 1 = legitimate, label 0 = phishing (UCI conv | CC BY 4.0 (UCI dataset page). Attribution required. | Static research dataset (cre |
| LegitPhish | Independent, manually verified phishing/legitimate URL  | CSV (raw URL + 17 structural/lexical f | 101,219 (63,678 phishing / 37,540 legitimate; 1  | ClassLabel 0 = phishing, 1 = legitimate | Open access under a Creative Commons licence (Data in B | Static; version 2 (v1 publis |
| UCI SMS Spam Collection | English spam/ham baseline for message classification | ZIP containing tab-separated SMSSpamCo | 5,574 (4,827 ham / 747 spam) - UCI catalogue and | ham = legitimate, spam = unsolicited/spam SMS | CC BY 4.0 (UCI dataset page). | Static (donated 2012). |
| PhishTank online-valid database | Community-verified, currently online phishing URLs | CSV: phish_id,url,phish_detail_url,sub | not verified (feed size changes hourly; measured | verified=yes AND online=yes for every row in this  | PhishTank terms point to the Cisco EULA; FAQ permits co | Hourly, on the hour (publish |
| URLhaus (abuse.ch / Spamhaus) | Malware-distribution URLs (NOT phishing URLs) | CSV / JSON database dumps; also RPZ, h | not verified (no key held; no data collected) | Malware-distribution URLs with online/offline stat | abuse.ch Terms of Use (updated 2025-11-04 / 2026-10-21) | Dumps regenerated every 5 mi |
| OpenPhish Community Feed | Current phishing URLs (community tier) | Plain text, one URL per line | not verified (varies; measured per collection ru | URLs published as active phishing by an automated  | OpenPhish Terms of Use - https://openphish.com/terms.ht | Every 12 hours for the commu |
| Tranco top-1M ranking | Popularity baseline / false-positive reduction (NOT a s | ZIP containing headerless CSV: rank,do | 1,000,000 (local file, list generated 2026-12-13 | No safety label. Rank = aggregated popularity posi | No licence stated for the combined list on the pages re | Daily by 00:00 UTC, 30-day r |
| I4C / NCRP public advisories and Daily Digest | Indian fraud techniques, impersonation methods and warn | HTML index + linked PDF advisories / i | not verified (portal did not respond from this e | Not a labelled dataset. Advisory text describing m | Government publication; reuse terms not verified. Treat | Not published as a machine-r |
| CERT-In advisories | Official Indian technical security advisories | HTML / linked PDF | not verified (page did not return a parseable li | Not a labelled dataset. | Government publication; reuse terms not verified. | Not published as a machine-r |
| CyberDost (I4C awareness channel) | Public cyber-safety awareness material and scam example | Social posts / infographics | not verified | Not a labelled dataset. | Platform terms apply; reuse rights not verified. | Irregular. |
| Digital Kavach curated Indian scam knowledge base | Behavioural Indian scam patterns in English, Hindi and  | JSON | measured at runtime (see reports/05_scam_taxonom | Each pattern carries example_origin = verified_adv | Project-authored content; advisory-derived behaviour is | Manual curation. |
| Digital Kavach synthetic Indian message corpus | Multilingual (en/hi/mr) training + hard-negative evalua | CSV: text,label,language,category,orig | measured at runtime | scam / safe. origin = synthetic for every row. | Project-authored synthetic content. | Manual curation. |

## Measured collection results (executed)

- **PhishTank online-valid database**: status=ok, records=41,981, verification=community_verified
- **OpenPhish Community Feed**: status=ok, records=300, verification=unverified_automated
- **URLhaus (abuse.ch / Spamhaus)**: status=disabled, records=0, verification=not_collected
- **Tranco top-1M ranking**: status=ok, records=1,000,000, verification=publisher_list
- **I4C / CERT-In / CyberDost public advisory research**: status=partial, records=4, verification=mixed

## Critical evaluation

1. **PhiUSIIL** is large and CC BY 4.0, but its two classes were collected differently. Near-perfect in-dataset scores are not evidence of real-world performance. Our external test confirmed this: the model flags 97.42% of bare Tranco homepage URLs as phishing.
2. **PhishTank** is community-verified and hourly, but only covers reported, still-online phishes. Absence is not safety.
3. **URLhaus** is a *malware* feed, not phishing. Keyless downloads are retired (HTTP 410). Free tier is not-for-profit; commercial use may need a paid Spamhaus subscription; AI-training rights require written confirmation. No data collected.
4. **OpenPhish community feed** is non-commercial use only and fully automated with no human verification (publisher statement). Its rows are stored as `suspicious_unverified`.
5. **Tranco** is a popularity ranking, not a safety certificate. Input rankings have mixed licences (Cloudflare Radar CC BY-NC 4.0 among them); confirm before commercial redistribution.
6. **LegitPhish** metadata is verified from the peer-reviewed Data in Brief article, but bulk download was blocked by a Cloudflare challenge. No records were fabricated.
7. **I4C / NCRP / CERT-In / CyberDost** are public advisories, not a complaint API. No private complaint records were accessed or assumed. `cybercrime.gov.in` did not respond from this environment.
8. **UCI SMS Spam Collection** (CC BY 4.0) is English, ~2011 and not Indian or scam-specific. It is used only as a baseline alongside clearly-labelled synthetic Indian messages.

## Reference URLs

- https://archive-beta.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- https://doi.org/10.1016/j.cose.2023.103545
- https://pmc.ncbi.nlm.nih.gov/articles/PMC12538017/
- https://doi.org/10.1016/j.dib.2025.111972
- https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- https://www.phishtank.com/developer_info.php
- https://phishtank.com/api_info.php
- https://urlhaus.abuse.ch/api/
- https://urlhaus.abuse.ch/about/
- https://openphish.com/phishing_feeds.html
- https://github.com/openphish/public_feed
- https://tranco-list.eu/
- https://doi.org/10.14722/ndss.2019.23386
- https://cybercrime.gov.in/Webform/Advisory.aspx
- https://cybercrime.gov.in/Webform/daily-digest.aspx
- https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf
- https://www.cert-in.org.in/
- https://x.com/CyberDost
