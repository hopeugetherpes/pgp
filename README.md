<h1 align="center">🔑 PGP</h1>

<p align="center">
  <strong>OpenPGP encryption, signatures, and key management — entirely inside your browser.</strong>
</p>

<p align="center">
  <a href="https://pgp-offline.anatole.co"><strong>Open PGP</strong></a>
  ·
  <a href="https://github.com/hopeugetherpes/pgp/releases/latest"><strong>Download the standalone app</strong></a>
  
</p>

# **Private OpenPGP, Without the Black Box**

PGP is a privacy-focused OpenPGP web application for generating keys and protecting messages or attachments without sending sensitive material to a server. Encryption, decryption, signing, and verification all happen locally on your device.

## Purpose

PGP makes the essential OpenPGP workflows understandable and accessible from a modern browser. It uses the recipient's public key for encryption, the corresponding private key for decryption, the sender's private key for signing, and the sender's public key for verification.

| Operation | Key required | What it accomplishes |
| --- | --- | --- |
| **Encrypt** | Recipient's **public key** | Creates data only the matching private key can decrypt |
| **Decrypt** | Recipient's **private key** | Recovers the encrypted message or attachment |
| **Sign** | Sender's **private key** | Proves control of the signing key and detects alteration |
| **Verify** | Sender's **public key** | Checks the signature and displays the signing identity details |

> [!IMPORTANT]
> Share public keys freely. Never send anyone your private key or its passphrase.

**Key Features:**

- 🔑 **PGP Key Generation** — Create passphrase-protected public/private key pairs with a revocation certificate
- 🧬 **Modern or Compatible Keys** — Choose **NIST P-384 (classical default)**, Curve25519, NIST P-256/P-521, or **RSA 4096 (legacy compatibility)**
- 🔐 **Message Encryption** — Encrypt text with the recipient's public key and optionally sign it
- 🔓 **Message Decryption** — Decrypt armored PGP messages and optionally require a valid sender signature
- ✍️ **Digital Signatures** — Create and verify cleartext signatures for messages
- 📎 **Attachment Protection** — Encrypt, decrypt, sign, and verify files locally
- 📨 **Email-Friendly Outputs** — Produce portable `.asc`, `.pgp`, and `.sig.asc` attachments
- 📦 **Streamed File Processing** — No application-imposed size cap; practical limits depend on the browser and available memory
- 💾 **Direct-to-Disk Output** — Supported Chromium browsers can stream large encrypted or decrypted results directly to disk
- 📴 **Standalone Offline Edition** — Run the complete application from one self-contained `pgp.html` file
- 🌐 **Local Processing** — No accounts, uploads, analytics, telemetry, APIs, or cryptographic backend
- 🎯 **Zero Knowledge** — There is no server-side component capable of receiving your keys, files, messages, or passphrases
- 📱 **Cross-Platform** — Works in modern desktop and mobile browsers
- 🌙 **Dark by default** — Switch between dark and light appearance using the header lightbulb. No browser storage is used for the theme.
- 🆓 **[Open Source](https://github.com/hopeugetherpes/pgp)** — Fully auditable code released under the [CC0](LICENSE) public-domain dedication

## 📖 Usage

### Generate a Key Pair

1. Visit the [🔑 PGP web application](https://pgp-offline.anatole.co)
2. Open **Generate**
3. Enter the required email address and, optionally, a name to attach to the public key
4. Protect the private key with a passphrase of at least 12 characters
5. Choose **NIST P-384 (classical default)**, Curve25519 or another NIST curve, or **RSA 4096 (legacy compatibility)**
6. Click **Generate key pair**
7. Download the public key, private key, and revocation certificate

Keep the private key and its passphrase separate and secret. Share only the public `.asc` key. Store the revocation certificate somewhere safe so the key can be invalidated if the private key is lost or compromised.

### Encrypt a Message

1. Open **Encrypt**
2. Paste or load the recipient's public key
3. Enter or load the message
4. Optionally enable **Sign with my private key**
5. Click **Encrypt message**
6. Copy the armored result or download `encrypted-message.asc`

The private signing key is optional. It authenticates the sender; it is not used to encrypt the message.

### Decrypt a Message

1. Open **Decrypt**
2. Paste the encrypted PGP message or load its `.asc` attachment
3. Add the private key corresponding to the recipient public key
4. Enter the private-key passphrase when required
5. Optionally require verification with the sender's public key
6. Click **Decrypt message**

### Sign or Verify a Message

- **Sign:** Add the message, your private key, and its passphrase to create a cleartext signed `.asc` message.
- **Verify:** Add the signed message and the sender's public key. PGP checks the signature and displays the signing key ID and fingerprint.

A valid signature proves that the message was signed by the corresponding private key and was not subsequently altered. It does not prove the owner's real-world identity unless you independently verify the public-key fingerprint.

### Encrypt or Decrypt an Attachment

1. Open **Files**
2. Choose **Encrypt** or **Decrypt**
3. Select the attachment
4. Supply the recipient's public key for encryption or the matching private key for decryption
5. Optionally sign during encryption or require signature verification during decryption
6. Save the resulting `.pgp` file or restored attachment

File input is processed as a stream. When the browser exposes the File System Access API, output can also be written directly to disk instead of being accumulated in memory.

### Sign or Verify an Attachment

- **Sign:** Select the original attachment and your private key to create a detached `.sig.asc` signature.
- **Verify:** Select the unchanged original file, its `.sig.asc` signature, and the sender's public key.

The detached signature does not contain the original file. Send both the unchanged file and its signature.

## ⚠️ Limitations

### Key and Passphrase Recovery

> [!WARNING]
> There is no account, escrow system, recovery email, or “forgot passphrase” option. A lost private key or forgotten passphrase cannot be recovered by this project. This is intentional.


### Signatures and Identity

A valid signature confirms cryptographic verification against the supplied public key—not a person's legal identity. Cleartext signatures canonicalize whitespace and line endings; a detached binary signature is appropriate when exact bytes matter. Compare the complete public-key fingerprint through a separate trusted channel before relying on it.

### File Size and Browser Memory

PGP streams file input without a fixed attachment-size limit. Text/key imports are limited to 16 MiB, decompressed OpenPGP packets to 1 GiB and imported Argon2-protected keys to 256 MiB of derivation memory. These defensive limits reject some oversized legacy inputs rather than exhausting the browser. Chromium browsers with direct-to-disk saving provide the best experience for very large files.

Browsers without the File System Access API buffer downloadable output in memory. Their practical maximum therefore depends on available RAM, browser limits, operating-system limits, and device stability. Mobile browsers and Safari may reach those limits earlier.

### Browser and Device Trust

Local processing protects data from a remote application server. It cannot protect secrets from a compromised browser, malicious extension, infected operating system, physical attacker, or untrusted device.

Copying content can expose it to clipboard history or synchronization, and downloads may be backed up or synced. Public keys disclose their user IDs, creation dates and fingerprints; ciphertext reveals approximate length and recipient key IDs, and external filenames remain visible.

The hosted version must download its static HTML, CSS, and JavaScript before it can run. For a workflow with no continuing network dependency, verify and open the standalone edition after disconnecting.

## Classical cryptography and post-quantum migration

The December 5, 2026 [joint statement](https://github.com/hopeugetherpes/pgp/blob/main/public/Joint%20statement%20from%20Anthropic%20and%20OpenAI%20on%20recent%20advances%20in%20cryptography%20_%20Anthropic.pdf) confirms mathematical weaknesses discovered in some existing cryptography but does not publish the affected algorithms or attack details. All key algorithms offered here are classical and must not be treated as post-quantum secure. P-384 is a conservative classical default, not a guarantee against the discoveries or quantum attacks. Existing key formats remain readable; avoid using this app for new long-lived sensitive data requiring post-quantum confidentiality or signatures. Use a reviewed implementation of standardized hybrid/post-quantum cryptography instead. See [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

## 🛡️ Security Architecture

PGP is designed around auditable, browser-side controls:

- **[OpenPGP.js](https://github.com/openpgpjs/openpgpjs)** — OpenPGP implementation used for every cryptographic operation
- **[OpenPGP](https://www.rfc-editor.org/rfc/rfc9580.html)** — interoperable message, key, encryption, and signature formats
- **Public-Key Encryption** — encryption requires the recipient's public key; private keys are reserved for decryption and signing
- **Protected Private Keys** — generated private keys are encrypted with the user-supplied passphrase using salted, iterated OpenPGP S2K (maximum standard count byte for new keys)
- **Signature Verification** — supports embedded message/file signatures, cleartext signatures, and detached file signatures
- **Ephemeral Handling** — keys, passphrases, messages, and file data are never intentionally persisted; clearing a form drops the application's references to those values
- **No Application Storage** — the application code uses no `localStorage`, IndexedDB, cookies, accounts, analytics, or telemetry
- **No Application Network Calls** — the deployed Content Security Policy sets `connect-src 'none'`
- **Hardened Standalone Build** — `pgp.html` uses `default-src 'none'` and embeds its required interface, styles, and JavaScript authorized by exact SHA-256 CSP hashes
- **Release Verification** — the build emits a SHA-256 checksum and a source-provenance record alongside the standalone file

> [!NOTE]
> Local processing describes application data and cryptographic operations. The hosted page itself is still downloaded from the web. The standalone edition can be downloaded once, verified, and then used with the network disconnected.

The hosting or CDN layer still receives ordinary HTTP connection metadata and may keep access logs or set operational cookies before the static page reaches the browser. That infrastructure is outside the JavaScript application's control. Use the verified standalone file with the network disconnected when this distinction matters to your threat model.

> [!CAUTION]
> JavaScript cannot guarantee forensic erasure of secrets from browser memory. After handling especially sensitive material, clear the fields, close the tab, and fully quit the browser. A compromised browser, extension, operating system, or device can still capture plaintext or key material.

## Development

### Prerequisites

- Node.js 22
- pnpm 11

### Installation

```bash
git clone https://github.com/hopeugetherpes/pgp.git
cd pgp
corepack enable
pnpm install --frozen-lockfile
pnpm dev
```

### Building

```bash
pnpm run build:static
```

The production build is a static site written to `dist/`. It also creates the portable offline release:

- `dist/index.html` — static web application entry point
- `dist/assets/pgp.css` — production stylesheet
- `dist/assets/pgp.js` — browser application and bundled OpenPGP implementation
- `dist/pgp.html` — complete self-contained offline application
- `dist/pgp.html.sha256` — SHA-256 checksum for the standalone application
- `dist/pgp.html.source.txt` — exact source commit and artifact digest

To run the same build and output checks used by Vercel:

```bash
pnpm run check
pnpm run build:vercel
pnpm audit --audit-level=low
```

The verification step rejects missing deployment files, an invalid standalone checksum, external runtime resources, application network APIs, persistent browser-storage APIs, obsolete platform callbacks, weakened security headers, and an invalid Vercel deploy-button target.

The production application is a static Vite build. The repository intentionally contains no server route, authentication layer, database adapter, analytics SDK, or cloud-runtime binding.


## ▲ Deploy to Vercel

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fhopeugetherpes%2Fpgp&project-name=pgp&repository-name=pgp)

PGP is configured for automatic deployment from GitHub:

1. In Vercel, choose **Add New → Project**
2. Import `https://github.com/hopeugetherpes/pgp`
3. Click **Deploy** without adding environment variables or changing the detected settings

The committed `vercel.json` selects the locked pnpm installation, verified static build, `dist/` output directory, and security headers. No server function, API, database, secret, or external runtime service is required.

With Vercel Git integration enabled, pushes to `main` deploy to production and pushes to other branches create preview deployments automatically.

## License

Released into the public domain under the [CC0 1.0 Universal](LICENSE) dedication.

---
