# Security Policy

This repository (`Blue-Frontier/ds-core`) holds the shared core and proxy engine
used by dev-sidecar. It follows the same security policy as the main project.

## Supported versions

Only the latest stable release is supported. Once the latest stable version
is published, all older builds are no longer supported immediately.
Pre-release, beta, local and unofficial development builds are unsupported.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

**Preferred: GitHub private vulnerability reporting on this repository**
(Security -> Advisories -> Report a vulnerability):
https://github.com/Blue-Frontier/ds-core/security/advisories/new

If GitHub private vulnerability reporting is unavailable, PGP-encrypted email
to **cuteomega@foxmail.com** is accepted as a fallback. Plain-text email reports
are not accepted; encrypt the report with the public key below and send the
encrypted message as a **plain-text attachment** (for example a `.asc` or
`.txt` file), not inline in the email body. This mailbox is hosted by Tencent
QQ Mail in mainland China so notifications can be received promptly.

The public key fingerprint is:

```
6C04 3D82 B6A3 5CC8 9C79  7773 47E3 F360 491D F7F9
```

Please include:

- dev-sidecar version, ds-core commit and operating system;
- steps to reproduce, or a minimal PoC;
- affected component (proxy engine, DNS/SNI/ECH, TLS/CA, rules engine, p2p, config loading);
- logs if relevant, with tokens and personal data removed;
- impact assessment if you have one.

## Scope

In scope:

- the proxy engine (`mitmproxy/`): TLS interception, certificate generation and CA handling;
- DNS/ECH/SNI handling, interception rules, config merging and compatibility code;
- the shared core (`core/`): plugin shell commands, privilege escalation helpers, update paths;
- vulnerabilities in code shared with the dev-sidecar GUI.

Out of scope:

- vulnerabilities in third-party dependencies (report them upstream, but tell us if a version bump is needed);
- issues that require the user to disable TLS verification (`proxy.verifySsl=false`) or use manual insecure compatibility rules;
- local privilege escalation unrelated to the proxy logic.

## Response

There is no fixed SLA and no guaranteed fix deadline. We will acknowledge a
report as soon as we can, share our assessment, and schedule a fix based on
severity and the release plan. There is no bug bounty, but we are happy to
credit reporters in the release notes unless you prefer to stay anonymous.

## PGP public key

```
-----BEGIN PGP PUBLIC KEY BLOCK-----

  mDMEatv48xYJKwYBBAHaRw8BAQdAc1VD4WyhnlKwgvzVsghPZfvs/NVOZfJtLiSy
  So9CN1a0ImN1dGUtb21lZ2EgPGN1dGVvbWVnYUBmb3htYWlsLmNvbT6IrwQTFgoA
  VxYhBGwEPYK2o1zInHl3c0fj82BJHff5BQJq2/jzGxSAAAAAAAQADm1hbnUyLDIu
  NSsxLjEyLDIsMQIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRBH4/Ng
  SR33+e4DAQCU4sdbhcbbHpkIqze9PhvJvaIxiUB+T/3+SuyRcYEFsQEApH3YKJim
  1QFoTv34JrLEMHSMKnFZz0epnxUy3TGxMAS4OARq2/jzEgorBgEEAZdVAQUBAQdA
  J46Jku2z1LSeI73O7PG/7gPe5TLHKDTovjL7+AJXyEkDAQgHiJQEGBYKADwWIQRs
  BD2CtqNcyJx5d3NH4/NgSR33+QUCatv48xsUgAAAAAAEAA5tYW51MiwyLjUrMS4x
  MiwyLDECGwwACgkQR+PzYEkd9/lktwEAj/i1e0MAMiQ/3Xjq1cy2RhBdZ7Dzugr7
  GTzMPxwmh3sBAKjgCrQC3tel8wP1hmiheioGoX/Lv55hD2+khk1ET/YP
  =utib
  -----END PGP PUBLIC KEY BLOCK-----
```
