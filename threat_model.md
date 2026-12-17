# OpenSC Threat Model

This document defines the security boundaries, trust assumptions, and scope used
to evaluate security reports for OpenSC. See [SECURITY.md](SECURITY.md) for
supported versions and private vulnerability reporting instructions.

## Overview

OpenSC is host-side middleware implementing smart card drivers, PKCS#15
abstractions, a PKCS#11 module (`opensc-pkcs11`), a Windows Minidriver, and
command-line tools (`pkcs11-tool`, `pkcs15-tool`, `opensc-tool`, etc.). It is
commonly loaded by browsers, SSH, SSSD, PAM, `p11-kit`, and Windows BaseCSP.

## Assets

- **Host process integrity:** Preventing memory corruption or arbitrary code
  execution in applications and system services that load OpenSC (such as
  `sshd`, `sssd`, `pam_pkcs11`, or Windows logon).
- **Host-side secrets:** Protecting PINs, decrypted plaintexts, derived or
  decapsulated session keys, and key material handled during import or
  initialization from unprivileged local attackers on the host.
- **Host-side enforcement:** Maintaining PKCS#11 login/session state checks and
  software-side cryptographic verification integrity.

## Trust Boundaries and Assumptions

1. **Physical token possession:** The user is assumed to be in physical
   possession of their smart card or token. Preventing a swapped, cloned, or
   crafted card from capturing the user's PIN (including physically swapping a
   card in a reader during an active session with PIN caching) is **out of
   scope**. In its default configuration, OpenSC enables many card drivers that
   transmit PINs in plaintext without authenticating the card, so a malicious
   card can always impersonate such a driver and receive the PIN regardless of
   card authentication or secure messaging in another driver.
2. **Untrusted card data vs. host safety:** Data returned by a smart card
   (ATR, APDU responses, ISO 7816/PKCS#15 files, ASN.1 structures, X.509
   certificates) processed by `libopensc`, `opensc-pkcs11`, or the Minidriver
   crosses a trust boundary and must not cause memory corruption, arbitrary
   code execution, or arbitrary file writes on the host.
3. **Local CLI and card-personalization tools:** Standalone local utilities
   (such as `cryptoflex-tool`, `pkcs15-init`, `opensc-explorer`, and card
   `*-tool` programs) operate under the invoking user's own privileges on local
   files (private keys, SSH keys, DKEK shares, profiles, configuration files)
   supplied by that user. Bugs triggered only by user-supplied local inputs do
   not cross a privilege boundary and are treated as regular bugs rather than
   security vulnerabilities.
4. **Private keys reside on the token:** In normal operation, private keys are
   stored on the smart card rather than in host memory. Consequently,
   out-of-bounds reads and uninitialized-memory reads (including uninitialized
   stack or heap bytes sent in APDUs to a card) are not considered security
   vulnerabilities unless they cause memory corruption (e.g., an uninitialized
   length, index, or pointer leading to an out-of-bounds write or invalid free)
   or demonstrably allow an attacker to exfiltrate sensitive host-side secrets
   (such as a PIN or session key). Note that while some historical OpenSC
   advisories tracked fuzzer-found OOB/uninitialized reads as low-severity
   CVEs, current policy treats those as regular public bugs/PRs.
5. **Host OS, reader, and hardware boundary:** The host OS, smart card reader
   firmware, and PC/SC daemon (`pcscd`) are trusted. Attackers who already have
   root/Administrator privileges on the host, debugger access to the process,
   malicious reader hardware, or direct USB/PC/SC bus access are outside
   OpenSC's threat model.
   Vulnerabilities in the smart card hardware, OS, or on-card applets
   themselves are also out of scope.
6. **Configuration boundary:** Security expectations apply to the default
   `opensc.conf` configuration. Issues that only occur under non-default or
   diagnostic settings (such as elevated `debug` log levels, `atomic = true`,
   or `use_file_caching = true`) are generally out of scope unless they cause
   host memory corruption or privilege escalation.

## In-Scope Security Vulnerabilities

Report the following privately according to [SECURITY.md](SECURITY.md) (only
when present on `master` **and** affecting a released version):

- **Memory corruption issues** (buffer overflows, use-after-free, out-of-bounds
  writes, integer overflows, or uninitialized variables controlling a write
  length/index/pointer leading to memory corruption) in `libopensc`,
  `opensc-pkcs11`, or the Minidriver triggered across a trust boundary (e.g.,
  by a crafted card, PKCS#15 structure, certificate, or untrusted API input).
- **Host-side authentication or authorization bypasses**, such as bypassing
  PKCS#11 login state checks or host-side signature verification.
- **Host-side cryptographic weaknesses**, such as padding oracles or timing
  side channels (e.g., in host-side RSA PKCS#1 v1.5 unpadding) that enable
  plaintext or key recovery.
- **Unintended disclosure of host-side secrets**, such as private keys, PINs,
  or session keys leaked to unprivileged local processes or written to logs or
  disk with insecure permissions under default settings.
- **Privilege escalation, arbitrary file writes, or command injection** in
  OpenSC libraries or tools.

## Out-of-Scope Issues

File the following as normal public issues or pull requests rather than private
security advisories:

- **PIN disclosure to a swapped, cloned, or crafted smart card**, including
  card-certificate validation or secure-messaging establishment bugs whose only
  impact is trusting or sending a PIN to a malicious card, or physically
  swapping a card in a reader during an authenticated session.
- **Out-of-bounds reads and uninitialized-memory reads** that do not cause
  memory corruption and lack a demonstrated mechanism to exfiltrate sensitive
  host-side secrets (including uninitialized bytes transmitted to a card during
  `pkcs15init` or normal APDUs).
- **Bugs in standalone CLI or card-personalization tools** (e.g.,
  `cryptoflex-tool`, `pkcs15-init`, `*-tool`) triggered only by malformed local
  keys, profiles, or options supplied by the user running the tool.
- **Issues already fixed on `master` or affecting only unreleased code on
  `master`** (no released version is affected, so no private advisory or CVE is
  needed).
- **Denial of service, functional bugs, or non-memory-corruption crashes**
  (e.g., NULL pointer dereferences, assertion failures, PIN retry/lockout bugs,
  missing `malloc`/`calloc` NULL checks, unbounded recursion / stack-exhaustion
  DoS, or crashes from a malicious card — a malicious card can already refuse
  to respond).
- **Card-driver metadata or on-card policy mismatches** (e.g., inaccurate key
  usage or `always_authenticate` attributes — actual access control is enforced
  by the smart card hardware).
- **Inherent protocol or API limitations** (e.g., `CKM_RSA_PKCS` returning a
  padding-error status as defined by PKCS#11 when an application exposes raw
  PKCS#1 v1.5 decryption as an oracle).
- **Issues requiring non-default or diagnostic configurations** (such as
  elevated `debug` levels, `atomic = true`, or `use_file_caching = true` in
  `opensc.conf`).
- **Attacks requiring local root/Administrator access**, malicious smart card
  reader firmware / PC/SC responses, or host bus-level interception.
- **Bugs in smart card hardware/firmware or third-party PKCS#11 modules.**
- **Unverified static-analysis findings** where end-to-end reachability and
  concrete security impact within this threat model have not been established.
