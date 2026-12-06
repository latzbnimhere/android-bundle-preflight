# v0.1.2 verification

Local, disposable Android bundle and test-only certificates; Android SDK Build Tools 36.1.0, Bundletool 1.18.3, Android Studio bundled Java tools.

| Test | Result |
|---|---|
| Signed synthetic AAB, independently pinned public certificate | PASS |
| Same AAB, matching SHA but no trusted certificate | UNKNOWN (strict verification reports an untrusted signer) |
| Unsigned AAB | FAIL |
| Signed AAB, wrong expected fingerprint | FAIL |
| Signed AAB with an unsigned extra asset | FAIL |

v0.1 returned UNKNOWN on the first fixture because the signer was not in the truststore. No nonzero jarsigner exit code is accepted in the pinned path. These are static results, not Google Play approval or device runtime evidence.

The five Java controls and the signed APK regression also ran on v0.1.2. The 13 unit tests cover a renamed/replaced caller path during tool invocations, 64-bit version identity, ELF edge cases, and rejection when a matching APK certificate is accompanied by a second signing certificate. APK and AAB runtime and Play-generated splits were not tested.
