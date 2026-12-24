# 08 - False-positive analysis

## URL model (in-distribution test set)

- False positives: 91
- False negatives: 440
- Most frequent FP domains:

  - `af.mil`: 27
  - `navy.mil`: 2
  - `usf.edu`: 2
  - `eatdirect.com`: 1
  - `schellgames.com`: 1
  - `cherry-design.com`: 1
  - `112112ww.com`: 1
  - `fs.is`: 1
  - `intel.com`: 1
  - `lindau-nobel.org`: 1

## Highest-risk false positives (investigated)

1. **Bare legitimate homepage URLs.** The URL model generalises to recent verified phishing URLs but is badly miscalibrated on legitimate-looking bare/structured URLs. This is a distribution-shift failure: PhiUSIIL's legitimate class was collected as full www. homepage URLs. The risk engine suppresses the ML signal for bare homepages and bounds ML evidence so it cannot produce a SCAM verdict alone.
2. **Hard-negative banking/OTP messages.** Hard-negative banking/OTP messages are the dominant failure mode of the message model.

### Safe messages incorrectly flagged by the message model (holdout)

- आपका ओटीपी 771204 है। इसे किसी के साथ साझा न करें।
- तुमचा ओटीपी 771204 आहे. हा कोड कोणालाही देऊ नका.

## Mitigations implemented

- `ml_applicability=low_bare_homepage` suppresses the URL ML signal for out-of-distribution links.
- Negation-aware indicator matching: "do not share your OTP" is a warning, not a credential request.
- Legitimate-context guard with a bounded score credit.
- ML evidence is bounded and cannot produce SCAM alone; verified feed matches are separate.

## End-to-end system

- Safe cases: 21, false positives: 0 (rate 0.0)
- Cases: []
