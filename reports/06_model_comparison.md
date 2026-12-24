# 06 - Model comparison report

Evaluated: 2026-12-14T20:41:52+00:00

## A. Phishing URL detection (PhiUSIIL, domain-grouped split)

All features are computed from the URL string only. `is_https` and `has_www` were excluded because they are collection artifacts in PhiUSIIL.

| Model | Accuracy | Precision | Recall | F1 | FPR | FNR | Train (s) | Infer (ms/1000) | Size (bytes) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| logistic_regression | 0.9754 | 0.9874 | 0.9604 | 0.9738 | 0.011 | 0.0396 | 9.03 | 0.23 | 1,685 |
| random_forest | 0.9832 | 0.9901 | 0.9744 | 0.9822 | 0.0088 | 0.0256 | 9.81 | 7.76 | 17,564,217 |
| hist_gradient_boosting | 0.9896 | 0.9962 | 0.9818 | 0.9889 | 0.0034 | 0.0182 | 4.43 | 11.69 | 234,441 |
| lightgbm | 0.9895 | 0.9983 | 0.9795 | 0.9888 | 0.0015 | 0.0205 | 1.77 | 5.74 | 283,166 |

**Selected:** `hist_gradient_boosting` (best F1 subject to FPR <= 5%).

## B. Scam-message classification

| Model | Test F1 | Test FPR | Holdout F1 | Holdout FPR | Holdout FNR | Size (bytes) |
|---|---:|---:|---:|---:|---:|---:|
| tfidf_word_logistic_regression | 0.946 | 0.0143 | 0.5714 | 0.6 | 0.0 | 183,531 |
| tfidf_char_logistic_regression | 0.9773 | 0.0055 | 0.5333 | 0.7 | 0.0 | 476,232 |
| tfidf_word_linear_svm | 0.9639 | 0.0055 | 0.8 | 0.2 | 0.0 | 172,879 |
| tfidf_word_random_forest | 0.9392 | 0.0044 | 0.6667 | 0.4 | 0.0 | 2,821,885 |

**Selected:** `tfidf_word_linear_svm` (lowest holdout FPR, then highest holdout F1).

Selection deliberately prioritises low false positives over raw accuracy.

## C. Brand-impersonation auxiliary model

Synthetic `.example` corpus: 141 positives / 3604 negatives. F1=1.0, FPR=0.0, size=121,786 bytes.

> This model is trained on 100% synthetic data. A perfect score here only shows it learned the generator. It is used as a weak corroborating signal only.
