/*
 * Core logic for the Secure E-Document Approval Prototype.
 *
 * It uses the browser's built-in Web Crypto API, so it needs no libraries.
 * All files are in standard formats:
 *
 *   - keys are PEM files (PKCS#8 private keys, SubjectPublicKeyInfo public
 *     keys); a private key with a passphrase is encrypted the standard way
 *     (PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC), so OpenSSL and other tools
 *     can read them, and keys made by OpenSSL can be used here;
 *   - approval records are JSON, signed with RSASSA-PSS / SHA-256 and a
 *     32-byte salt over a canonical form of the record (see canonicalPayload).
 *
 * Nothing in this file touches the page, so it also runs under Node.js
 * (see tests/core.test.js).
 */
(function (root) {
  "use strict";

  const subtle = root.crypto && root.crypto.subtle;

  const KEY_SIZE = 2048;
  const ALGORITHM = "RSA-2048 / RSASSA-PSS / SHA-256";
  const RECORD_VERSION = 1;
  const RECORD_SUFFIX = ".approval.json";
  const DECISIONS = ["APPROVED", "REJECTED"];
  const PBKDF2_ITERATIONS = 600000;

  // Fields covered by the signature, in the order they are written to the record.
  const SIGNED_FIELDS = [
    "version",
    "document_name",
    "document_sha256",
    "signer",
    "role",
    "decision",
    "comment",
    "signed_at",
    "algorithm",
    "public_key_fingerprint",
  ];

  const RSA_PSS = { name: "RSA-PSS", hash: "SHA-256" };
  const PSS_PARAMS = { name: "RSA-PSS", saltLength: 32 };

  /** A problem the user can fix: wrong passphrase, wrong file, etc. */
  class ApprovalError extends Error {
    constructor(message) {
      super(message);
      this.name = "ApprovalError";
    }
  }

  function requireCrypto() {
    if (!subtle) {
      throw new ApprovalError(
        "This browser does not offer the Web Crypto API. Open the page over " +
        "https://, from localhost, or as a local file in a current browser."
      );
    }
  }

  // ------------------------------------------------------------------------
  // Bytes, text, hex, base64, PEM
  // ------------------------------------------------------------------------

  const encoder = new TextEncoder();

  function utf8(text) {
    return encoder.encode(text);
  }

  function concat(parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function fromHex(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function toBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  /** Strict base64 decoding: anything outside the base64 alphabet is an error. */
  function fromBase64(text) {
    if (typeof text !== "string" || text.length % 4 !== 0 ||
        !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
      throw new ApprovalError("Invalid base64 data.");
    }
    const binary = atob(text);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  function pemEncode(label, der) {
    const lines = toBase64(der).match(/.{1,64}/g).join("\n");
    return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
  }

  /** Returns {label, der} for the first PEM block in the text, or null. */
  function pemDecode(text) {
    const match = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(String(text));
    if (!match) return null;
    const body = match[2];
    if (body.includes(":")) return { label: match[1], der: null, headers: true };
    try {
      return { label: match[1], der: fromBase64(body.replace(/\s+/g, "")) };
    } catch (err) {
      return null;
    }
  }

  // ------------------------------------------------------------------------
  // A very small DER (ASN.1) reader and writer, enough for key files
  // ------------------------------------------------------------------------

  function readTlv(bytes, pos) {
    if (pos + 2 > bytes.length) throw new ApprovalError("Malformed key data.");
    const tag = bytes[pos];
    let length = bytes[pos + 1];
    let p = pos + 2;
    if (length & 0x80) {
      const n = length & 0x7f;
      if (n < 1 || n > 4 || p + n > bytes.length) throw new ApprovalError("Malformed key data.");
      length = 0;
      for (let i = 0; i < n; i++) length = length * 256 + bytes[p++];
    }
    const end = p + length;
    if (end > bytes.length) throw new ApprovalError("Malformed key data.");
    return { tag, end, content: bytes.subarray(p, end) };
  }

  function children(content) {
    const out = [];
    let pos = 0;
    while (pos < content.length) {
      const item = readTlv(content, pos);
      out.push(item);
      pos = item.end;
    }
    return out;
  }

  function intValue(content) {
    let n = 0;
    for (const b of content) n = n * 256 + b;
    return n;
  }

  function tlv(tag, ...parts) {
    const body = concat(parts);
    const len = body.length;
    let header;
    if (len < 0x80) {
      header = [tag, len];
    } else {
      const lenBytes = [];
      for (let n = len; n > 0; n = Math.floor(n / 256)) lenBytes.unshift(n & 0xff);
      header = [tag, 0x80 | lenBytes.length, ...lenBytes];
    }
    return concat([Uint8Array.from(header), body]);
  }

  const derSeq = (...parts) => tlv(0x30, ...parts);
  const derOctets = (bytes) => tlv(0x04, bytes);
  const derOid = (hex) => tlv(0x06, fromHex(hex));
  const DER_NULL = Uint8Array.from([0x05, 0x00]);

  function derInt(n) {
    const bytes = [];
    do {
      bytes.unshift(n & 0xff);
      n = Math.floor(n / 256);
    } while (n > 0);
    if (bytes[0] & 0x80) bytes.unshift(0);
    return tlv(0x02, Uint8Array.from(bytes));
  }

  // Object identifiers, as the hex of their DER content.
  const OID = {
    rsaEncryption: "2a864886f70d010101",
    pbes2: "2a864886f70d01050d",
    pbkdf2: "2a864886f70d01050c",
    hmacWithSHA1: "2a864886f70d0207",
    hmacWithSHA256: "2a864886f70d0209",
    hmacWithSHA384: "2a864886f70d020a",
    hmacWithSHA512: "2a864886f70d020b",
    aes128cbc: "608648016503040102",
    aes256cbc: "60864801650304012a",
  };
  const PRF_HASHES = {
    [OID.hmacWithSHA1]: "SHA-1",
    [OID.hmacWithSHA256]: "SHA-256",
    [OID.hmacWithSHA384]: "SHA-384",
    [OID.hmacWithSHA512]: "SHA-512",
  };
  const AES_BITS = { [OID.aes128cbc]: 128, [OID.aes256cbc]: 256 };

  /** OID of the key algorithm in a SubjectPublicKeyInfo or PrivateKeyInfo. */
  function keyAlgorithmOid(der, isPrivate) {
    try {
      const parts = children(readTlv(der, 0).content);
      const algId = parts[isPrivate ? 1 : 0];
      return toHex(children(algId.content)[0].content);
    } catch (err) {
      return null;
    }
  }

  // ------------------------------------------------------------------------
  // Passphrase protection of private keys (PKCS#8 + PBES2)
  // ------------------------------------------------------------------------

  async function passphraseKey(passphrase, salt, iterations, hash, bits, usage) {
    const base = await subtle.importKey("raw", utf8(passphrase), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash },
      base,
      { name: "AES-CBC", length: bits },
      false,
      [usage]
    );
  }

  async function encryptPkcs8(der, passphrase) {
    const salt = root.crypto.getRandomValues(new Uint8Array(16));
    const iv = root.crypto.getRandomValues(new Uint8Array(16));
    const key = await passphraseKey(passphrase, salt, PBKDF2_ITERATIONS, "SHA-256", 256, "encrypt");
    const encrypted = new Uint8Array(await subtle.encrypt({ name: "AES-CBC", iv }, key, der));
    return derSeq(
      derSeq(
        derOid(OID.pbes2),
        derSeq(
          derSeq(
            derOid(OID.pbkdf2),
            derSeq(derOctets(salt), derInt(PBKDF2_ITERATIONS), derSeq(derOid(OID.hmacWithSHA256), DER_NULL))
          ),
          derSeq(derOid(OID.aes256cbc), derOctets(iv))
        )
      ),
      derOctets(encrypted)
    );
  }

  async function decryptPkcs8(der, passphrase) {
    let salt, iterations, hash, bits, iv, data;
    try {
      const [algId, encrypted] = children(readTlv(der, 0).content);
      const [schemeOid, params] = children(algId.content);
      if (toHex(schemeOid.content) !== OID.pbes2) throw new Error("not PBES2");
      const [kdf, cipher] = children(params.content);
      const [kdfOid, kdfParams] = children(kdf.content);
      if (toHex(kdfOid.content) !== OID.pbkdf2) throw new Error("not PBKDF2");
      const kp = children(kdfParams.content);
      salt = kp[0].content;
      iterations = intValue(kp[1].content);
      hash = "SHA-1"; // the default when no PRF is named
      for (const item of kp.slice(2)) {
        if (item.tag === 0x30) hash = PRF_HASHES[toHex(children(item.content)[0].content)];
      }
      const [cipherOid, ivItem] = children(cipher.content);
      bits = AES_BITS[toHex(cipherOid.content)];
      iv = ivItem.content;
      data = encrypted.content;
      if (!hash || !bits) throw new Error("unsupported cipher");
    } catch (err) {
      throw new ApprovalError(
        "This encrypted private key uses a format this page does not support " +
        "(it supports PBES2 with PBKDF2 and AES-128/256-CBC)."
      );
    }
    const key = await passphraseKey(passphrase, salt, iterations, hash, bits, "decrypt");
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-CBC", iv }, key, data));
    } catch (err) {
      throw wrongPassphrase();
    }
  }

  function wrongPassphrase() {
    return new ApprovalError(
      "Could not open the private key. The passphrase is wrong or the file " +
      "is not a PEM private key."
    );
  }

  // ------------------------------------------------------------------------
  // Hashing
  // ------------------------------------------------------------------------

  /** SHA-256 of some bytes, as 64 hexadecimal characters. */
  async function hashBytes(data) {
    requireCrypto();
    return toHex(await subtle.digest("SHA-256", data));
  }

  // ------------------------------------------------------------------------
  // Keys
  // ------------------------------------------------------------------------

  /** Create a new RSA key pair: {privateKey, publicKey}. */
  async function generateKeyPair() {
    requireCrypto();
    return subtle.generateKey(
      { ...RSA_PSS, modulusLength: KEY_SIZE, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ["sign", "verify"]
    );
  }

  /** Serialise a private key as PEM text. With a passphrase it is encrypted. */
  async function privateKeyToPem(privateKey, passphrase) {
    const der = new Uint8Array(await subtle.exportKey("pkcs8", privateKey));
    if (passphrase) return pemEncode("ENCRYPTED PRIVATE KEY", await encryptPkcs8(der, passphrase));
    return pemEncode("PRIVATE KEY", der);
  }

  async function publicKeyToPem(publicKey) {
    return pemEncode("PUBLIC KEY", new Uint8Array(await subtle.exportKey("spki", publicKey)));
  }

  function isPrivateKeyEncrypted(pemText) {
    return String(pemText).includes("ENCRYPTED");
  }

  /** Load a PEM private key. Returns {privateKey, publicKey}. */
  async function loadPrivateKey(pemText, passphrase) {
    requireCrypto();
    const pem = pemDecode(pemText);
    if (!pem) throw new ApprovalError("The file is not a PEM private key.");
    if (pem.headers || pem.label === "RSA PRIVATE KEY") {
      throw new ApprovalError(
        "This is an old-style 'RSA PRIVATE KEY' file. Only PKCS#8 keys " +
        "('PRIVATE KEY' or 'ENCRYPTED PRIVATE KEY') are supported."
      );
    }

    let der;
    const encrypted = pem.label === "ENCRYPTED PRIVATE KEY";
    if (encrypted) {
      if (!passphrase) throw new ApprovalError("This private key is encrypted. Enter its passphrase.");
      der = await decryptPkcs8(pem.der, passphrase);
    } else if (pem.label === "PRIVATE KEY") {
      if (passphrase) {
        throw new ApprovalError("This private key is not encrypted, so it takes no passphrase.");
      }
      der = pem.der;
    } else {
      throw new ApprovalError("The file is not a PEM private key.");
    }

    const algorithm = keyAlgorithmOid(der, true);
    if (algorithm === null && encrypted) throw wrongPassphrase();
    if (algorithm !== OID.rsaEncryption) throw new ApprovalError("Only RSA private keys are supported.");

    let privateKey;
    try {
      privateKey = await subtle.importKey("pkcs8", der, RSA_PSS, true, ["sign"]);
    } catch (err) {
      throw encrypted ? wrongPassphrase() : new ApprovalError("The file is not a PEM private key.");
    }
    // Web Crypto cannot take the public half of a private key directly, so
    // rebuild it from the modulus (n) and exponent (e).
    const jwk = await subtle.exportKey("jwk", privateKey);
    const publicKey = await subtle.importKey(
      "jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, RSA_PSS, true, ["verify"]
    );
    return { privateKey, publicKey };
  }

  async function loadPublicKey(pemText) {
    requireCrypto();
    const pem = pemDecode(pemText);
    if (!pem || pem.label !== "PUBLIC KEY") throw new ApprovalError("The file is not a PEM public key.");
    if (keyAlgorithmOid(pem.der, false) !== OID.rsaEncryption) {
      throw new ApprovalError("Only RSA public keys are supported.");
    }
    try {
      return await subtle.importKey("spki", pem.der, RSA_PSS, true, ["verify"]);
    } catch (err) {
      throw new ApprovalError("The file is not a PEM public key.");
    }
  }

  /** SHA-256 of the public key. A short way to say *which* key was used. */
  async function fingerprint(publicKey) {
    return hashBytes(await subtle.exportKey("spki", publicKey));
  }

  // ------------------------------------------------------------------------
  // Signing
  // ------------------------------------------------------------------------

  /**
   * The exact bytes that get signed: only the SIGNED_FIELDS, keys sorted, no
   * extra spaces, non-ASCII characters written as they are (not escaped),
   * encoded as UTF-8. Signer and verifier always build identical bytes.
   */
  function canonicalPayload(record) {
    const payload = {};
    for (const name of [...SIGNED_FIELDS].sort()) payload[name] = record[name];
    return utf8(JSON.stringify(payload));
  }

  /** The current UTC time to the second, e.g. 2026-12-07T22:27:57+00:00 */
  function utcNow() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "+00:00");
  }

  /**
   * Hash the document and sign an approval record for it.
   *   documentBytes: the document's contents (ArrayBuffer or Uint8Array)
   *   documentName : its file name, e.g. "purchase_request.txt"
   *   keys         : {privateKey, publicKey} from loadPrivateKey or generateKeyPair
   */
  async function signDocument(documentBytes, documentName, keys, details) {
    requireCrypto();
    const { signer = "", role = "", comment = "" } = details || {};
    const decision = String((details && details.decision) || "APPROVED").toUpperCase();
    if (!DECISIONS.includes(decision)) {
      throw new ApprovalError("Decision must be one of: " + DECISIONS.join(", "));
    }
    if (!signer.trim()) throw new ApprovalError("The signer name cannot be empty.");

    const record = {
      version: RECORD_VERSION,
      document_name: documentName,
      document_sha256: await hashBytes(documentBytes),
      signer: signer.trim(),
      role: role.trim(),
      decision,
      comment: comment.trim(),
      signed_at: utcNow(),
      algorithm: ALGORITHM,
      public_key_fingerprint: await fingerprint(keys.publicKey),
    };
    const signature = await subtle.sign(PSS_PARAMS, keys.privateKey, canonicalPayload(record));
    record.signature = toBase64(signature);
    return record;
  }

  function defaultRecordName(documentName) {
    return documentName + RECORD_SUFFIX;
  }

  /** The record as JSON text, indented by two spaces. */
  function recordToJson(record) {
    return JSON.stringify(record, null, 2);
  }

  function parseRecord(text) {
    let record;
    try {
      record = JSON.parse(text);
    } catch (err) {
      throw new ApprovalError("The approval record is not valid JSON.");
    }
    if (record === null || typeof record !== "object" || Array.isArray(record)) {
      throw new ApprovalError("The approval record is not a JSON object.");
    }
    const missing = [...SIGNED_FIELDS, "signature"].filter((n) => !(n in record));
    if (missing.length) {
      throw new ApprovalError("The approval record is missing fields: " + missing.join(", "));
    }
    return record;
  }

  // ------------------------------------------------------------------------
  // Verifying
  // ------------------------------------------------------------------------

  /**
   * Run the three checks that together prove an approval is genuine.
   *   1. Integrity    - the document still has the hash that was signed.
   *   2. Key identity - the public key supplied is the one named in the record.
   *   3. Signature    - the signature over the record is valid for that key,
   *                     so the record was not edited and came from the holder
   *                     of the private key.
   * Returns {checks: [{name, passed, detail}], record, valid, summary}.
   */
  async function verifyDocument(documentBytes, record, publicKey) {
    requireCrypto();
    const checks = [];

    const actualHash = await hashBytes(documentBytes);
    const sameHash = actualHash === record.document_sha256;
    checks.push({
      name: "Document integrity",
      passed: sameHash,
      detail: sameHash
        ? "SHA-256 matches the signed hash."
        : "The document has changed since it was signed.\n" +
          `    signed hash : ${record.document_sha256}\n` +
          `    current hash: ${actualHash}`,
    });

    const sameKey = (await fingerprint(publicKey)) === record.public_key_fingerprint;
    checks.push({
      name: "Public key identity",
      passed: sameKey,
      detail: sameKey
        ? "The public key matches the fingerprint in the record."
        : "This is not the public key named in the record.",
    });

    let signatureOk = false;
    try {
      const signature = fromBase64(record.signature);
      signatureOk = await subtle.verify(PSS_PARAMS, publicKey, signature, canonicalPayload(record));
    } catch (err) {
      signatureOk = false;
    }
    checks.push({
      name: "Signature",
      passed: signatureOk,
      detail: signatureOk
        ? "The signature is valid for this public key."
        : "The signature does not match. Either the approval record was " +
          "edited, or it was signed with a different private key.",
    });

    const valid = checks.every((c) => c.passed);
    let summary;
    if (valid) {
      const role = record.role ? ` (${record.role})` : "";
      summary = `VALID - document ${record.decision} by ${record.signer}${role} at ${record.signed_at}`;
    } else {
      summary = "INVALID - failed: " + checks.filter((c) => !c.passed).map((c) => c.name).join(", ");
    }
    return { checks, record, valid, summary };
  }

  const api = {
    KEY_SIZE,
    ALGORITHM,
    RECORD_VERSION,
    RECORD_SUFFIX,
    DECISIONS,
    SIGNED_FIELDS,
    ApprovalError,
    hashBytes,
    generateKeyPair,
    privateKeyToPem,
    publicKeyToPem,
    isPrivateKeyEncrypted,
    loadPrivateKey,
    loadPublicKey,
    fingerprint,
    canonicalPayload,
    signDocument,
    defaultRecordName,
    recordToJson,
    parseRecord,
    verifyDocument,
  };

  root.EDoc = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
