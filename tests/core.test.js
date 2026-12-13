// Tests for public/js/core.js. Run with:  npm test
//
// Besides testing core.js on its own, these check it against Node's OpenSSL,
// so the key files and signatures are known to be in standard formats.

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const nodeCrypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const core = require("../public/js/core.js");

const DOC = new TextEncoder().encode(
  "PURCHASE REQUEST PR-2026-0142\nItem: 10 laptops\nAmount: 8,500.00 USD\n"
);
const DETAILS = { signer: "Alice Khan", role: "Finance Manager", comment: "Within budget" };

let alice;
let mallory;

test.before(async () => {
  alice = await core.generateKeyPair();
  mallory = await core.generateKeyPair();
});

test("hash matches a known SHA-256 value", async () => {
  assert.equal(
    await core.hashBytes(new TextEncoder().encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("a signed approval verifies", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  assert.equal(record.decision, "APPROVED");
  assert.match(record.signed_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/);
  const result = await core.verifyDocument(DOC, record, alice.publicKey);
  assert.ok(result.valid, result.summary);
  assert.match(result.summary, /^VALID - document APPROVED by Alice Khan \(Finance Manager\)/);
});

test("attack A: changing the document is detected", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  const changed = new TextEncoder().encode(new TextDecoder().decode(DOC).replace("8,500", "85,000"));
  const result = await core.verifyDocument(changed, record, alice.publicKey);
  assert.equal(result.valid, false);
  assert.deepEqual(result.checks.map((c) => c.passed), [false, true, true]);
});

test("attack B: editing the record is detected", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  const forged = { ...record, signer: "Mallory Vance" };
  const result = await core.verifyDocument(DOC, forged, alice.publicKey);
  assert.deepEqual(result.checks.map((c) => c.passed), [true, true, false]);
});

test("attack C: signing with another key is detected", async () => {
  const fake = await core.signDocument(DOC, "doc.txt", mallory, DETAILS);
  const result = await core.verifyDocument(DOC, fake, alice.publicKey);
  assert.deepEqual(result.checks.map((c) => c.passed), [true, false, false]);
});

test("a bad base64 signature fails instead of throwing", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  const result = await core.verifyDocument(DOC, { ...record, signature: "not base64!" }, alice.publicKey);
  assert.equal(result.checks[2].passed, false);
});

test("sign rejects bad input", async () => {
  await assert.rejects(core.signDocument(DOC, "d", alice, { signer: "  " }), core.ApprovalError);
  await assert.rejects(core.signDocument(DOC, "d", alice, { signer: "A", decision: "MAYBE" }), core.ApprovalError);
});

test("record JSON round-trips and missing fields are reported", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  assert.deepEqual(core.parseRecord(core.recordToJson(record)), record);
  assert.throws(() => core.parseRecord("[]"), /not a JSON object/);
  assert.throws(() => core.parseRecord("{"), /not valid JSON/);
  assert.throws(() => core.parseRecord('{"version":1}'), /missing fields: document_name/);
});

test("canonical payload: sorted keys, compact, raw UTF-8", () => {
  const record = {
    version: 1, document_name: "d.txt", document_sha256: "ab", signer: "Zoë \"Z\"",
    role: "", decision: "APPROVED", comment: "line1\nline2\t\u0001", signed_at: "t",
    algorithm: core.ALGORITHM, public_key_fingerprint: "cd", signature: "ignored",
  };
  const expected =
    '{"algorithm":"RSA-2048 / RSASSA-PSS / SHA-256","comment":"line1\\nline2\\t\\u0001",' +
    '"decision":"APPROVED","document_name":"d.txt","document_sha256":"ab",' +
    '"public_key_fingerprint":"cd","role":"","signed_at":"t","signer":"Zoë \\"Z\\"","version":1}';
  assert.equal(new TextDecoder().decode(core.canonicalPayload(record)), expected);
});

test("plain PEM keys round-trip and keep the fingerprint", async () => {
  const loaded = await core.loadPrivateKey(await core.privateKeyToPem(alice.privateKey));
  const pub = await core.loadPublicKey(await core.publicKeyToPem(alice.publicKey));
  const fp = await core.fingerprint(alice.publicKey);
  assert.equal(await core.fingerprint(loaded.publicKey), fp);
  assert.equal(await core.fingerprint(pub), fp);
});

test("encrypted keys need the right passphrase", async () => {
  const pem = await core.privateKeyToPem(alice.privateKey, "correct horse");
  assert.ok(core.isPrivateKeyEncrypted(pem));
  const loaded = await core.loadPrivateKey(pem, "correct horse");
  assert.equal(await core.fingerprint(loaded.publicKey), await core.fingerprint(alice.publicKey));
  await assert.rejects(core.loadPrivateKey(pem, "wrong"), /passphrase is wrong/);
  await assert.rejects(core.loadPrivateKey(pem), /Enter its passphrase/);
});

test("non-key files are rejected", async () => {
  await assert.rejects(core.loadPrivateKey("hello"), /not a PEM private key/);
  await assert.rejects(core.loadPublicKey("hello"), /not a PEM public key/);
  const ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  await assert.rejects(
    core.loadPublicKey(ec.publicKey.export({ type: "spki", format: "pem" })),
    /Only RSA public keys/
  );
});

// ---- Interoperability with OpenSSL ------------------------------------

test("OpenSSL can open an encrypted key made here", async () => {
  const pem = await core.privateKeyToPem(alice.privateKey, "pa55 wörd");
  const key = nodeCrypto.createPrivateKey({ key: pem, format: "pem", passphrase: "pa55 wörd" });
  const spki = nodeCrypto.createPublicKey(key).export({ type: "spki", format: "der" });
  assert.equal(nodeCrypto.createHash("sha256").update(spki).digest("hex"),
               await core.fingerprint(alice.publicKey));
});

test("an encrypted key written by OpenSSL opens here", async () => {
  // The usual OpenSSL format for passphrase-protected keys: PKCS#8, AES-256-CBC.
  const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "secret" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const loaded = await core.loadPrivateKey(privateKey, "secret");
  const record = await core.signDocument(DOC, "doc.txt", loaded, DETAILS);
  const result = await core.verifyDocument(DOC, record, await core.loadPublicKey(publicKey));
  assert.ok(result.valid, result.summary);
});

test("OpenSSL verifies a signature made here, and the other way round", async () => {
  const record = await core.signDocument(DOC, "doc.txt", alice, DETAILS);
  const pubPem = await core.publicKeyToPem(alice.publicKey);
  const pss = { padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
  const payload = core.canonicalPayload(record);

  assert.ok(nodeCrypto.verify("sha256", payload, { key: pubPem, ...pss },
                              Buffer.from(record.signature, "base64")));

  const privPem = await core.privateKeyToPem(alice.privateKey);
  const theirs = nodeCrypto.sign("sha256", payload, { key: privPem, ...pss });
  const result = await core.verifyDocument(DOC, { ...record, signature: theirs.toString("base64") },
                                           alice.publicKey);
  assert.ok(result.valid, result.summary);
});

// The sample record in sample/ was signed before this test existed, so it
// guards against format changes. The key files are git-ignored, so this runs
// only where they exist.
const ROOT = path.join(__dirname, "..");
const SAMPLE = path.join(ROOT, "sample", "purchase_request.txt");
const SAMPLE_RECORD = SAMPLE + ".approval.json";
const SAMPLE_PUB = path.join(ROOT, "keys", "alice_public.pem");
const haveSample = [SAMPLE, SAMPLE_RECORD, SAMPLE_PUB].every((p) => fs.existsSync(p));

test("verifies the sample approval record", { skip: !haveSample }, async () => {
  const record = core.parseRecord(fs.readFileSync(SAMPLE_RECORD, "utf8"));
  const pub = await core.loadPublicKey(fs.readFileSync(SAMPLE_PUB, "utf8"));
  const result = await core.verifyDocument(fs.readFileSync(SAMPLE), record, pub);
  // Integrity may legitimately fail if the sample was edited after signing;
  // key identity and signature prove the formats match.
  assert.ok(result.checks[1].passed, "fingerprint format changed");
  assert.ok(result.checks[2].passed, "signature does not verify");
});
