# Security Policy

## Supported Versions

OpenSC releases are made roughly once a year, unless important security is discovered.

OpenSC does not release micro updates for previously released versions and does not
backport security fixes into them. Only the last release is supported.

| Version  | Supported          |
| -------- | ------------------ |
| 0.27.0+  | :white_check_mark: |
| < 0.27.0 | :x:                |

## Reporting a Vulnerability

If you discovered security vulnerability in supported version of OpenSC,
you can either report it with a button "Report a vulnerability" in
[Security tab](https://github.com/OpenSC/OpenSC/security/advisories/new)
(Do not create normal public issue with security relevant information!)
or you can send email to any recently active
project developers frankmorgner(at)gmail.com, deengert(at)gmail.com and/or
jakuje(at)gmail.com .

You can expect update on the issue no later than in two weeks.

Accepted low-severity issues are typically fixed and disclosed with the next
scheduled release, while high or critical issues may trigger an earlier release.
Published and historical advisories are listed in GitHub's Security tab and on
the [OpenSC security advisories wiki](https://github.com/OpenSC/OpenSC/wiki/OpenSC-security-advisories).

If you use GitHub's private vulnerability reporting, make sure to submit
ONE advisory per issue. The CVE assignment requires that the issue is
self-contained. Assigning a CVE number for multiple issues (even if from
similar class of weaknesses) is complicated. Bulk reports bundling multiple
findings will be closed.

Before submitting a private advisory, verify that the issue is still present on
the `master` branch **and** affects a supported release. Issues that are already
fixed on `master` or only affect unreleased code should be reported publicly.

## Threat Model

Before filing a private advisory, please review [threat_model.md](threat_model.md).
In particular, OpenSC assumes the user is in physical possession of their token:
PIN disclosure to a swapped, cloned, or crafted smart card (including
card-certificate or secure-messaging validation bugs that only affect trusting
a malicious card) is out of scope, whereas memory corruption issues triggered by
a crafted card remain in scope.

## What Qualifies as a Security Issue

Please use the private vulnerability reporting process only for issues that have **security impact** within OpenSC's [threat model](threat_model.md). This includes, but is not limited to:

- Memory corruption issues (such as buffer overflows, use-after-free, or out-of-bounds writes) in `libopensc`, `opensc-pkcs11`, or the Minidriver triggered across a trust boundary (e.g., by crafted cards, PKCS#15 data, certificates, or untrusted API inputs)
- Host-side authentication or authorization bypasses (e.g., bypassing PKCS#11 login state or software signature verification)
- Cryptographic weaknesses in host-side implementations (e.g., padding oracles or side channels enabling plaintext/key recovery)
- Unintended disclosure of host-side secrets (e.g., private keys, PINs, or session keys leaked to unprivileged local processes or written to logs/disk insecurely under default settings)
- Privilege escalation, arbitrary file writes, or command injection
- Code execution vulnerabilities

The following types of issues are **out of scope** for private security advisories and should instead be filed as normal public issues or pull requests:

- PIN disclosure to a swapped, cloned, or crafted smart card, including card-certificate validation or secure-messaging establishment bugs whose impact is limited to trusting a malicious card
- Physical card swapping in a reader during an active session (including cached PIN replay)
- Out-of-bounds reads and uninitialized-memory reads that do not cause memory corruption or demonstrably disclose sensitive host-side data (private keys reside on the token, not in host memory; while some older advisories tracked fuzzer-found OOB/uninitialized reads as low-severity CVEs, OpenSC now handles these as regular public issues/PRs)
- Bugs in standalone local CLI or card-personalization tools (e.g., `cryptoflex-tool`, `sc-hsm-tool`, `pkcs15-init`, `*-tool`) triggered only by user-supplied local files or arguments
- Issues already fixed on `master`, or bugs affecting only unreleased code on `master`
- Denial of service, functional/metadata bugs, or crashes without memory corruption (e.g., NULL pointer dereferences, missing allocation checks, stack-exhaustion recursion, or minor crashes without a clear security implication)
- Issues or secret exposure requiring non-default configurations (e.g., elevated `debug` levels, `atomic = true`, or `use_file_caching = true` in `opensc.conf`) or malicious reader/PC/SC responses
- Build failures or installation problems
- General bugs without security impact, feature requests, usability improvements, or performance issues
- Unverified static-analysis findings where reachability and security impact within the threat model have not been established

If you are genuinely unsure whether your finding qualifies as a security issue after checking [threat_model.md](threat_model.md), please err on the side of caution and report it through the private channel.
