"""Command line interface for the Secure E-Document Approval Prototype.

    python cli.py keygen --name alice
    python cli.py hash   sample/purchase_request.txt
    python cli.py sign   sample/purchase_request.txt --key keys/alice_private.pem --signer "Alice Khan" --role "Finance Manager"
    python cli.py verify sample/purchase_request.txt --pub keys/alice_public.pem
    python cli.py demo
"""

from __future__ import annotations

import argparse
import getpass
import shutil
import sys
import tempfile
from pathlib import Path

from edoc import core


def _print_result(result: core.VerificationResult) -> None:
    for check in result.checks:
        mark = "PASS" if check.passed else "FAIL"
        print(f"  [{mark}] {check.name}: {check.detail}")
    print()
    print("  " + result.summary())


def cmd_keygen(args: argparse.Namespace) -> int:
    passphrase = args.passphrase
    if args.ask_passphrase:
        passphrase = getpass.getpass("New passphrase for the private key: ")
        if passphrase != getpass.getpass("Repeat passphrase: "):
            raise core.ApprovalError("The two passphrases are different.")
    key = core.generate_key_pair()
    private_path, public_path = core.save_key_pair(key, args.out, args.name, passphrase)
    print(f"Private key : {private_path}  (keep secret"
          f"{', passphrase protected' if passphrase else ', NOT passphrase protected'})")
    print(f"Public key  : {public_path}  (share with anyone who verifies)")
    print(f"Fingerprint : {core.fingerprint(key.public_key())}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    print(f"SHA-256  {core.hash_file(args.document)}  {args.document}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    passphrase = args.passphrase
    if passphrase is None and core.is_private_key_encrypted(args.key):
        passphrase = getpass.getpass("Passphrase for the private key: ")
    key = core.load_private_key(args.key, passphrase)
    record = core.sign_document(
        args.document, key, args.signer, args.role, args.decision, args.comment
    )
    out = core.save_record(record, args.out or core.default_record_path(args.document))
    print(f"Document : {args.document}")
    print(f"SHA-256  : {record['document_sha256']}")
    print(f"Decision : {record['decision']} by {record['signer']}"
          + (f" ({record['role']})" if record["role"] else ""))
    print(f"Signed at: {record['signed_at']}")
    print(f"Record   : {out}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    record = core.load_record(args.record or core.default_record_path(args.document))
    public_key = core.load_public_key(args.pub)
    result = core.verify_document(args.document, record, public_key)
    print(f"Verifying {args.document}")
    _print_result(result)
    return 0 if result.valid else 1


def cmd_demo(_args: argparse.Namespace) -> int:
    """A full walk-through in a temporary folder, including three attacks."""
    work = Path(tempfile.mkdtemp(prefix="edoc_demo_"))
    try:
        doc = work / "purchase_request.txt"
        doc.write_text(
            "PURCHASE REQUEST PR-2026-0142\n"
            "Item: 10 laptops for the IT lab\n"
            "Amount: 8,500.00 USD\n"
            "Requested by: Omar Saleh\n",
            encoding="utf-8",
        )

        print("STEP 1  Generate a key pair for the approver (Alice)")
        alice = core.generate_key_pair()
        print(f"  public key fingerprint: {core.fingerprint(alice.public_key())}\n")

        print("STEP 2  Hash the document")
        print(f"  SHA-256: {core.hash_file(doc)}\n")

        print("STEP 3  Alice signs the approval with her PRIVATE key")
        record = core.sign_document(doc, alice, "Alice Khan", "Finance Manager",
                                    "APPROVED", "Within the Q4 budget.")
        record_path = core.save_record(record, core.default_record_path(doc))
        print(f"  record written: {record_path.name}")
        print(f"  signature     : {record['signature'][:48]}...\n")

        print("STEP 4  Anyone verifies with Alice's PUBLIC key")
        _print_result(core.verify_document(doc, record, alice.public_key()))

        print("\nATTACK A  Someone changes the amount in the document")
        doc.write_text(doc.read_text(encoding="utf-8").replace("8,500.00", "85,000.00"),
                       encoding="utf-8")
        _print_result(core.verify_document(doc, record, alice.public_key()))
        doc.write_text(doc.read_text(encoding="utf-8").replace("85,000.00", "8,500.00"),
                       encoding="utf-8")

        print("\nATTACK B  Someone edits the record to change who approved")
        forged = dict(record, signer="Mallory Vance")
        _print_result(core.verify_document(doc, forged, alice.public_key()))

        print("\nATTACK C  Mallory signs with her own key and claims to be Alice")
        mallory = core.generate_key_pair()
        fake = core.sign_document(doc, mallory, "Alice Khan", "Finance Manager")
        _print_result(core.verify_document(doc, fake, alice.public_key()))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py", description="Secure E-Document Approval Prototype"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create a private/public key pair")
    p.add_argument("--name", required=True, help="key owner, used in the file names")
    p.add_argument("--out", default="keys", help="folder for the key files (default: keys)")
    p.add_argument("--passphrase", help="encrypt the private key with this passphrase")
    p.add_argument("--ask-passphrase", action="store_true",
                   help="type the passphrase at a hidden prompt instead")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("hash", help="show the SHA-256 hash of a document")
    p.add_argument("document")
    p.set_defaults(func=cmd_hash)

    p = sub.add_parser("sign", help="sign an approval for a document")
    p.add_argument("document")
    p.add_argument("--key", required=True, help="approver's private key (.pem)")
    p.add_argument("--signer", required=True, help="approver's name")
    p.add_argument("--role", default="", help="approver's job title")
    p.add_argument("--decision", default="APPROVED", type=str.upper, choices=core.DECISIONS)
    p.add_argument("--comment", default="")
    p.add_argument("--passphrase", help="passphrase of the private key (asked if needed)")
    p.add_argument("--out", help="record file (default: <document>.approval.json)")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="verify a signed approval")
    p.add_argument("document")
    p.add_argument("--pub", required=True, help="approver's public key (.pem)")
    p.add_argument("--record", help="record file (default: <document>.approval.json)")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("demo", help="run a complete example with tampering attacks")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except core.ApprovalError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
