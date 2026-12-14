# Phase 3 - Data collection report

Executed: 2026-12-14T19:09:57+00:00 -> 2026-12-14T19:11:18+00:00

## Download / collection results

| Source | Status | Bytes | SHA-256 (first 16) | Note |
|---|---|---:|---|---|
| phiusiil | downloaded | 15,376,007 | 0a639fd03aea6308 | CC BY 4.0 (UCI dataset page). Attribution required. |
| sms_spam_collection | downloaded | 203,415 | 1587ea43e58e82b1 | CC BY 4.0 (UCI dataset page). |
| legitphish | skipped | 0 |  | Mendeley Data file endpoints returned a Cloudflare 403 challenge; manual download required |
| phishtank | downloaded | 8,068,981 | 30db2f9863c03680 | Rate limits (HTTP 509 when exceeded); automation restrictions in archived OpenDNS terms; v |
| openphish | downloaded | 15,508 | e7451214fe172872 | NON-COMMERCIAL USE ONLY - openphish.com/terms.html |
| urlhaus | disabled | 0 |  | URLHAUS_AUTH_KEY not set. Keyless URLhaus downloads return HTTP 410. |
| tranco | downloaded | 9,685,321 | 98de56b0500c35d7 | No licence stated for the combined list on the pages read. Input rankings have mixed licen |

## Feed results (evidence classes kept separate)

| Feed | Category | Status | Records | Verification |
|---|---|---|---:|---|
| PhishTank online-valid database | verified_phishing | ok | 41,981 | community_verified |
| OpenPhish Community Feed | suspicious_unverified | ok | 300 | unverified_automated |
| URLhaus (abuse.ch / Spamhaus) | malware_urls | disabled | 0 | not_collected |
| Tranco top-1M ranking | popularity_baseline | ok | 1,000,000 | publisher_list |
| I4C / CERT-In / CyberDost public advisory research | government_advisory | partial | 4 | mixed |

## Validation

| Source | OK | Rows | Format | Issues |
|---|---|---:|---|---|
| phiusiil | True | 235,795 | csv |  |
| sms_spam_collection | True | 5,574 | tsv |  |
| phishtank | True | 41,981 | csv |  |
| tranco | True | 999,999 | csv |  |
| openphish | True | 300 | txt |  |
| curated_indian_scam_kb | True | 7 | json |  |

## Errors and limitations

- Mendeley Data file endpoints returned a Cloudflare 403 challenge; manual download required. No data fabricated.
- URLHAUS_AUTH_KEY not set. Keyless URLhaus downloads return HTTP 410.
- URLHAUS_AUTH_KEY not set. Keyless URLhaus downloads return HTTP 410.
- i4c_advisories: SSLError: HTTPSConnectionPool(host='cybercrime.gov.in', port=443): Max retries exceeded with url: /Webform/Advisory.aspx (Caused by SSLError(SSLEOFError(8, '[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1035)')))
- i4c_daily_digest: SSLError: HTTPSConnectionPool(host='cybercrime.gov.in', port=443): Max retries exceeded with url: /Webform/daily-digest.aspx (Caused by SSLError(SSLEOFError(8, '[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1035)')))
- No URLhaus data was collected: keyless downloads are retired (HTTP 410).
- LegitPhish metadata was verified but the CSV was not downloaded (Cloudflare challenge).
- I4C/NCRP private complaint records are not public and were not accessed.
- OpenPhish community feed is non-commercial use only; its rows are stored as unverified/suspicious.
- Popular-domain rankings are evidence of popularity, not safety.
