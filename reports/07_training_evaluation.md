# 07 - Training and evaluation report

Evaluated: 2026-12-14T20:41:52+00:00

## URL model

- Train rows: 182,418; test rows: 50,906
- Split: GroupShuffleSplit by registered domain, test_size=0.2, seed=42
- Selected: `hist_gradient_boosting`
- Test F1=0.9889, FPR=0.0034, FNR=0.0182

## External, time-separated evaluation (not used for model selection)

- Recent verified PhishTank URLs (2026-02-13T18:09:12+00:00 to 2026-12-14T17:54:55+00:00): n=4,000, detection rate=0.9798
- Tranco control, bare `https://domain/` URLs: n=4,000, flag rate=**0.9742**
- Tranco control, `https://www.domain/index.html`: flag rate=**1.0**

> ⚠ The URL model generalises to recent verified phishing URLs but is badly miscalibrated on legitimate-looking bare/structured URLs. This is a distribution-shift failure: PhiUSIIL's legitimate class was collected as full www. homepage URLs. The risk engine suppresses the ML signal for bare homepages and bounds ML evidence so it cannot produce a SCAM verdict alone.

> Tranco popularity is not ground truth for safety; these are diagnostic flag rates.

## Message model

- Combined rows: 5,311; train=4,248, test=1,063, untouched holdout=14
- Holdout FPR of selected model: 0.2

> The message model's in-distribution test FPR is low, but its hard-negative holdout FPR is high. This is why the risk engine never lets an ML score alone produce a SCAM verdict.

## Confusion matrices

![URL](confusion_matrix_url.png) ![Message](confusion_matrix_message.png) ![Message holdout](confusion_matrix_message_holdout.png) ![Brand](confusion_matrix_brand.png)
