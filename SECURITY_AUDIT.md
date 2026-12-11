# PGP security review — 2026-12-11

## Scope and verdict

This is a source review and targeted regression test, not an independent
cryptographic certification or proof of absence of vulnerabilities. The
audited baseline is `6eab2cd8b4f5a2b73848905fb2cf4d1221e395ed` (main, before
the changes in this review). Scope: application and cryptographic calls, browser
data handling, Vite and portable artifact, dependency lock, CI and Git history.
No genuine user secrets were used.

No critical or high-severity **application vulnerability was demonstrated**
in the reviewed revision. A stale verification result was a material
authenticity/UI weakness, and several defense-in-depth and availability
issues were identified. Classical cryptography is a separate, serious
long-term threat: nothing in this review makes legacy OpenPGP post-quantum.

## Cryptographic architecture

| Component | Observed behavior |
| --- | --- |
| Library | OpenPGP.js 6.3.3, locked by pnpm; no custom cryptographic primitive |
| Key generation | Classical v4-compatible keys: ECDSA/ECDH NIST curves, legacy EdDSA/Curve25519 ECDH, or RSA-4096; each generated private key has passphrase protection and revocation material |
| Key protection | Salted iterated OpenPGP S2K (baseline count byte 224, after hardening 255, the maximum standard encoding, 65,011,712 bytes of hashing per digest); this is not Argon2id or memory-hard protection |
| Encryption | Hybrid OpenPGP session-key encryption to the selected recipient public key; preferred AES-256, with negotiated algorithms and legacy integrity-protected or AEAD packets according to recipient preferences |
| Integrity | OpenPGP.js defaults reject unauthenticated messages and unauthenticated output streaming; now explicitly set in both decryption paths |
| Signatures | Cleartext and detached binary signatures, optional embedded signatures; all supplied signature checks must succeed when verification is requested; fingerprints are shown for the supplied verification key |
| Randomness | Library uses browser CSPRNG/Web Crypto with fallback implementations; no user-supplied randomness or home-grown key derivation |

Private-key passphrases do not independently protect ciphertext encrypted
to a public key. If the underlying asymmetric problem became practically
solvable, recovering the recipient private key or session key could
bypass the private-key file's passphrase; signatures could be forged.
OpenPGP does not give forward secrecy: stored ciphertext may be exposed
if its corresponding private key is later compromised. P-384/P-521 are
still classical; switching from Curve25519 to P-384 does not create PQ
security, nor cure a generalized ECC attack. RSA-4096 is not quantum-safe.

The 5 December 2026 OpenAI/Anthropic statement confirms undisclosed
mathematical weaknesses found in existing cryptography and says the findings
do not affect NIST post-quantum standards or pose an immediate public threat.
It does not confirm a practical break of RSA-2048, Curve25519 or any
particular curve. In the hypothetical 2^(n/3) ECC attack discussed publicly,
a ~256-bit group would have ~85 bits of work and P-384 ~128 bits, if that
attack actually applied at that cost; those figures are not measured
security levels for this app. A real attack's scope and cost are unknown.
A user needing long-term confidentiality should use an independently
reviewed implementation of standardized hybrid/PQ encryption rather than
relying on a classical-key upgrade. PQ signatures require separate
algorithms. No experimental PQ scheme was added to this OpenPGP tool.

## Findings and dispositions

| ID | Severity | Baseline observation | Disposition |
| --- | --- | --- | --- |
| P-01 | Medium | A previous successful verification or decryption could remain visible after changing the message, key, file or signature, or after a failing decryption. Asynchronous operations could publish an obsolete result. | Invalidate results on edits, including imports and drops; guard publication against input-revision changes; clear old results at the start; guard file commit after verification. |
| P-02 | Low | Offline document allowed arbitrary inline JavaScript. No exploitable HTML injection sink was found, but CSP gave weaker defense in depth. | Hash-authorize embedded scripts, deny inline handlers and JS eval, retain WebAssembly for portability, verify hashes during the build. Vercel's generic offline HTTP CSP still permits inline scripts so it can accommodate dynamic build hashes; the document policy is stricter and both apply. |
| P-03 | Medium (availability) | Imported armored text could be arbitrarily large, decompression unlimited, and library Argon2 allocation limit very high. | Bound file text/key imports to 16 MiB, decompressed OpenPGP messages to 1 GiB and private-key Argon2 derivation memory to 256 MiB. This may reject exceptionally large legacy inputs; raw attachment input is still streamed. Browser memory exhaustion is not eliminated. |
| P-04 | Low | Passphrases remained in UI after crypto operations; plaintext and keys could be eligible for spellcheck, autocorrection, autofill or clipboard synchronization. | Clear passphrases after attempts, disable browser text assistance where supported, warn about clipboard; no claim of forensic erasure or forced browser behavior. |
| P-05 | Low | Filenames could retain Unicode bidi controls; key export filename included the entered email. | Strip control/bidi characters and avoid embedding email in generated key filename. Existing attachment filenames remain visible. |
| P-06 | Low | Import handler read React event.currentTarget after an asynchronous await; direct save picker could lose its Window receiver; decrypted direct-write completion could display a filename not actually selected. | Capture input synchronously, call picker with Window receiver, distinguish suggested direct-save filename. A user can still rename the destination in the picker. |
| P-07 | Medium (strategic) | UI recommended Curve25519 by default and gave no notice of the classical cryptography threat. | P-384 as conservative classical default; explicit linked warning for all classical algorithms; all existing choices and decryption interoperability retained. |
| P-08 | Low | Minimum 12-character passphrase is not an entropy guarantee; default S2K work factor is lower than maximum standard iteration encoding. | Retain compatibility, increase standard S2K work factor for newly generated keys, tell users to choose long unique random passphrases. Existing key protection is unchanged. |
| P-09 | Low | Vercel installed dependencies with lifecycle scripts enabled unlike CI. | Use frozen lockfile and ignore scripts consistently; verified build. |
| P-10 | Residual risk | Holder of substituted recipient public key can decrypt the resulting message; fingerprint identity is external to this app. | Explicit guidance to compare the recipient fingerprint independently; no key directory or automatic trust introduced. |
| P-11 | Residual risk | Offline checksum and provenance are not authentication, and a compromised host/source can replace both. | Existing verification guide retained, no claim of a signed release; verify against independent trusted digest/signature. Manual GPG signing script is present but no signing key was available. |

## Privacy and threat model

All reviewed operations run locally, without a server-side application, upload
endpoint, accounts, analytics, application storage or API calls. The static
host sees IP address, request time, user agent and asset paths; CDN cookies or
provider logs are outside the application. Browser DevTools, extensions,
malware, memory, clipboard history, downloads, cloud synchronization and
untrusted input files remain outside its protection. Copy/download are explicit
user actions; avoid copying private keys to synchronized clipboards.

A public key can disclose user ID/email, creation time, fingerprint and key
structure. Ciphertext leaks approximate size, recipient key identifiers in
ordinary OpenPGP packets, and the external filename. Signatures reveal signing
key identifiers, creation time and potentially library-specific notation.
A valid signature does not establish a human identity; cleartext signatures
canonicalize certain whitespace and line endings, and detached signatures
authenticate binary content rather than an external filename. Decrypted data
may contain malware: verification is not a content safety scan.

The streaming writer commits only after consumption and required signature
verification; errors abort an open writable stream. The browser may create a
temporary or empty destination when selecting a save file; direct-to-disk
saving is not guaranteed to use bounded memory for every packet or platform.
No promise is made about forensic erasure or secure deletion.

## Supply chain, audit and regression evidence

- Locked dependencies: `pnpm install --frozen-lockfile --ignore-scripts`;
  `pnpm audit --json` reported zero advisories across 218 lock entries
  (87 production and 131 development counted by the audit tool) at review
  time. This does not cover unpublished vulnerabilities or certify every
  bundled library. No added runtime dependency.
- Examined CI, pinned GitHub Actions, Dependabot configuration, static Vite
  build, deployment headers, offline build and checksum verification.
- Targeted history scan across 98 reachable commits for common private-key,
  GitHub token, AWS access-key and registry token patterns in non-generated
  sources found no candidate paths. This is not a full secret-scanning
  service and excludes generated dist, vendor and lockfile.
- Six automated tests: protected key and wrong passphrase, signed text round
  trip and wrong recipient, rejection of unsigned ciphertext when required,
  tampered ciphertext, changed cleartext/wrong verification key, detached
  binary signature tampering. Added to CI.
- TypeScript check, static and offline builds, CSP and checksum verification
  passed. Browser check on Chromium 158.0.8127.0 from file://: text and
  signed binary-file encryption/decryption, exact output, signature status
  invalidation after edits, rejected altered cleartext, passphrase clearing,
  no HTTP(S) requests or unexpected CSP violations; injected arbitrary
  inline script blocked. Browser test uses synthetic keys and a buffered
  download path, not native direct-write dialogs.
- No fresh WebKit, Firefox, Ladybird, mobile Safari or large adversarial-file
  benchmark, independent penetration test, exhaustive fuzzing or formal
  cryptographic review was performed.

## Follow-up priorities

1. Keep OpenPGP.js and the full lockfile updated; monitor security advisories.
2. Do not treat this as a post-quantum application; use a reviewed hybrid/PQ
   implementation for secrets requiring long-term confidentiality and monitor
   standard OpenPGP interoperability work.
3. Independently validate release signatures/provenance, deploy only trusted
   revisions, and verify offline copies against a trusted digest.
4. Add independent review, resource/fuzz tests and cross-browser runtime
   tests; test both native direct-write and buffered download paths.

## References

- OpenAI/Anthropic joint statement, 2026-12-05:
  https://openai.com/index/joint-statement-recent-advances-cryptography/
- U.S. government statement, 2026-12-02:
  https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf
- OpenPGP RFC 9580: https://www.rfc-editor.org/rfc/rfc9580.html
- OpenPGP.js: https://github.com/openpgpjs/openpgpjs
- NIST post-quantum standards: https://csrc.nist.gov/projects/post-quantum-cryptography
