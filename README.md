# Secure E-Document Approval Prototype

Sign an approval for a document with a private key, and let anyone verify it
with the matching public key. Built on **public-key cryptography (RSA)** and
**hashing (SHA-256)**.

It is a web page that runs entirely in the browser, using the browser's
built-in Web Crypto API. It needs no install and no libraries, and no file
leaves the computer.

## What it proves

| Property        | Meaning                                              | How                                   |
|-----------------|------------------------------------------------------|---------------------------------------|
| Integrity       | The document was not changed after approval          | SHA-256 hash of the document          |
| Authenticity    | The approval really came from the named approver     | RSA signature checked with public key |
| Non-repudiation | The approver cannot later deny having approved       | Only they hold the private key        |

## Running it

Open `public/index.html` in a current browser (Chrome, Edge, Firefox or Safari).

Or serve it at a URL with Node.js 20 or newer:

```
npm start
```

and go to <http://localhost:8765>.

### Deploying

There is no build step: `public/` is the whole site. Upload that folder to
any static host (GitHub Pages, Netlify, Cloudflare Pages, an S3 bucket, or a
plain web server). It must be served over `https://`, because browsers only
offer the Web Crypto API on secure pages (`localhost` counts as secure).

## Using it

1. **Create keys**: enter the approver's name and a passphrase, click
   *Generate key pair*, and download both key files. Keep the private key
   secret; share the public key. The page warns you before closing if the
   private key has not been downloaded yet.
2. **Sign a document**: choose a document (or click *Use a sample document*)
   and the private key, then fill in the approver, decision and comment and
   click *Sign document*. Download the approval record and keep it next to
   the document as `<document>.approval.json`.
3. **Verify an approval**: choose the document, the approval record and the
   signer's public key, then click *Verify*. The result says whether the
   approval is genuine and which checks passed or failed. Edit the document in
   a text editor and verify again to see the tampering detected.
4. **Demo**: runs the whole flow with a sample purchase request, then tries
   three attacks: changing the document, editing the approval record, and
   signing with someone else's key. Each one is shown being caught.

Files can be chosen with the drop zones or dragged onto them. On the Sign and
Verify steps you can drop several files anywhere on the page at once: they are
sorted into the right boxes by their content. Each box checks its file
straight away, so picking a public key where the private key belongs (or the
other way round) is flagged before you sign or verify.

Each step fills in the next one, so you can go from Create keys to Verify
without picking the same files again. Steps can be linked directly with
`#keys`, `#sign`, `#verify` and `#demo`.

## How it works

**Signing**

1. Compute the SHA-256 hash of the document.
2. Build an approval record: document name, hash, approver, role, decision,
   comment, time, algorithm, and the fingerprint of the approver's public key.
3. Sign that record with the approver's RSA private key (RSASSA-PSS, SHA-256,
   32-byte salt). The signed bytes are the record's fields as compact JSON
   with sorted keys, so signer and verifier always build the same bytes.
4. Save the record and signature as `<document>.approval.json`. The document
   itself is not modified.

**Verifying** runs three checks, and all must pass:

1. *Document integrity*: the document's current hash equals the hash in the record.
2. *Public key identity*: the public key supplied is the one named in the record.
3. *Signature*: the signature over the record is valid for that public key.

Because the hash is inside the signed record, an attacker cannot change the
document and then simply update the hash: the signature would no longer match.

### Approval record

```json
{
  "version": 1,
  "document_name": "purchase_request.txt",
  "document_sha256": "d90dd3a1...7569f9a",
  "signer": "Alice Khan",
  "role": "Finance Manager",
  "decision": "APPROVED",
  "comment": "Within the Q4 budget.",
  "signed_at": "2026-12-07T22:27:57+00:00",
  "algorithm": "RSA-2048 / RSASSA-PSS / SHA-256",
  "public_key_fingerprint": "c27975e0...c959465c",
  "signature": "cphap81G...tjqbUMXlg=="
}
```

### Key files

Keys are standard PEM files: PKCS#8 for private keys and SubjectPublicKeyInfo
for public keys. A passphrase-protected private key is encrypted with PBES2
(PBKDF2-HMAC-SHA256, 600,000 iterations, AES-256-CBC). OpenSSL can read these
files, and RSA keys made by OpenSSL in the same formats work here.

## Project structure

```
public/                 the web app; deploy this folder as-is
  index.html            the page
  css/style.css         styles, with light and dark themes
  js/core.js            hashing, keys, signing, verifying (Web Crypto)
  js/app.js             page logic: tabs, file pickers, output
tests/
  core.test.js          tests for core.js, including checks against OpenSSL
scripts/
  serve.js              local web server used by `npm start`
sample/                 example document to approve
docs/                   project report and presentation slides
keys/                   place for your key files (git-ignored)
package.json            `npm start` and `npm test`; no dependencies
```

`core.js` does not touch the page, so the same file runs in the browser and
under Node.js for the tests.

## Running the tests

```
npm test
```

## Limitations

This is a prototype. It does not prove who a public key belongs to; in a real
system a certificate authority (PKI) does that. The signing time comes from the
signer's own clock, and there is no way to revoke a stolen key. Keep private
keys out of version control: `keys/` is listed in `.gitignore` for that reason.
