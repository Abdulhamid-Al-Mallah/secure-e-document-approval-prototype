# Secure E-Document Approval Prototype

Sign an approval for a document with a private key, and let anyone verify it
with the matching public key. Built on **public-key cryptography (RSA)** and
**hashing (SHA-256)**.

## What it proves

| Property        | Meaning                                              | How                                   |
|-----------------|------------------------------------------------------|---------------------------------------|
| Integrity       | The document was not changed after approval          | SHA-256 hash of the document          |
| Authenticity    | The approval really came from the named approver     | RSA signature checked with public key |
| Non-repudiation | The approver cannot later deny having approved       | Only they hold the private key        |

## Setup

Requires Python 3.10 or newer.

```
pip install -r requirements.txt
```

## Graphical interface

```
python gui.py
```

1. **Keys** tab: enter a name, optionally a passphrase, click *Generate key pair*.
2. **Sign approval** tab: choose a document, fill in the approver, click *Sign document*.
3. **Verify approval** tab: click *Verify*. Edit the document in Notepad and
   verify again to see the tampering detected.

## Command line

```
python cli.py keygen --name alice --ask-passphrase
python cli.py hash   sample/purchase_request.txt
python cli.py sign   sample/purchase_request.txt --key keys/alice_private.pem --signer "Alice Khan" --role "Finance Manager" --comment "Within budget"
python cli.py verify sample/purchase_request.txt --pub keys/alice_public.pem
python cli.py demo
```

`demo` runs the whole flow in a temporary folder and then tries three attacks:
changing the document, editing the approval record, and signing with someone
else's key. `verify` exits with code 0 when valid and 1 when not.

## How it works

**Signing**

1. Compute the SHA-256 hash of the document.
2. Build an approval record: document name, hash, approver, role, decision,
   comment, time, algorithm, and the fingerprint of the approver's public key.
3. Sign that record with the approver's RSA private key (RSASSA-PSS, SHA-256).
4. Save the record and signature next to the document as
   `<document>.approval.json`. The document itself is not modified.

**Verifying** runs three checks, and all must pass:

1. *Document integrity*: the document's current hash equals the hash in the record.
2. *Public key identity*: the public key supplied is the one named in the record.
3. *Signature*: the signature over the record is valid for that public key.

Because the hash is inside the signed record, an attacker cannot change the
document and then simply update the hash: the signature would no longer match.

## Files

| Path                     | Purpose                                             |
|--------------------------|-----------------------------------------------------|
| `edoc/core.py`           | Hashing, key handling, signing, verifying           |
| `cli.py`                 | Command line interface                              |
| `gui.py`                 | Tkinter graphical interface                         |
| `tests/test_core.py`     | Unit tests: `python -m unittest -v`                 |
| `sample/`                | Example document to approve                         |
| `docs/`                  | Project report and presentation slides              |

## Limitations

This is a prototype. It does not prove who a public key belongs to; in a real
system a certificate authority (PKI) does that. The signing time comes from the
signer's own clock, and there is no way to revoke a stolen key.
