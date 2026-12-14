"""Graphical interface for the Secure E-Document Approval Prototype.

    python gui.py

Three tabs: create keys, sign an approval, verify an approval.
All cryptography is done by edoc/core.py, the same code the command line uses.
"""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from edoc import core

PEM_TYPES = [("PEM key", "*.pem"), ("All files", "*.*")]
RECORD_TYPES = [("Approval record", "*.json"), ("All files", "*.*")]


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Secure E-Document Approval Prototype")
        self.geometry("760x560")
        self.minsize(680, 500)

        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        self._build_keys_tab(tabs)
        self._build_sign_tab(tabs)
        self._build_verify_tab(tabs)

    # ---- small helpers ---------------------------------------------------

    def _file_row(self, parent, row, label, variable, filetypes=None, on_pick=None):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=variable).grid(
            row=row, column=1, sticky="ew", padx=6, pady=4)

        def browse():
            path = filedialog.askopenfilename(filetypes=filetypes or [("All files", "*.*")])
            if path:
                variable.set(path)
                if on_pick:
                    on_pick(path)

        ttk.Button(parent, text="Browse...", command=browse).grid(row=row, column=2, pady=4)

    def _text_row(self, parent, row, label, variable, show=None):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=variable, show=show).grid(
            row=row, column=1, columnspan=2, sticky="ew", padx=(6, 0), pady=4)

    def _output(self, parent, row):
        box = tk.Text(parent, height=10, wrap="word", font=("Consolas", 10), state="disabled")
        box.grid(row=row, column=0, columnspan=3, sticky="nsew", pady=(10, 0))
        box.tag_configure("good", foreground="#0a7d2c")
        box.tag_configure("bad", foreground="#b3261e")
        box.tag_configure("bold", font=("Consolas", 11, "bold"))
        parent.rowconfigure(row, weight=1)
        parent.columnconfigure(1, weight=1)
        return box

    @staticmethod
    def _write(box, parts):
        """parts: list of (text, tags) tuples."""
        box.configure(state="normal")
        box.delete("1.0", "end")
        for text, tags in parts:
            box.insert("end", text, tags)
        box.configure(state="disabled")

    def _run(self, action):
        """Run an action and show core errors in a dialog instead of crashing."""
        try:
            action()
        except core.ApprovalError as exc:
            messagebox.showerror("Problem", str(exc), parent=self)

    # ---- Keys tab ----------------------------------------------------------

    def _build_keys_tab(self, tabs):
        frame = ttk.Frame(tabs, padding=14)
        tabs.add(frame, text="1. Keys")
        self.key_name = tk.StringVar()
        self.key_dir = tk.StringVar(value=str(Path.cwd() / "keys"))
        self.key_pass = tk.StringVar()

        ttk.Label(frame, wraplength=700, justify="left", text=(
            "Create a key pair for an approver. The PRIVATE key signs approvals "
            "and must stay secret. The PUBLIC key is given to anyone who needs "
            "to check them."
        )).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        self._text_row(frame, 1, "Owner name", self.key_name)
        ttk.Label(frame, text="Save in folder").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self.key_dir).grid(
            row=2, column=1, sticky="ew", padx=6, pady=4)
        ttk.Button(frame, text="Browse...", command=self._pick_key_dir).grid(row=2, column=2)
        self._text_row(frame, 3, "Passphrase (optional)", self.key_pass, show="*")

        ttk.Button(frame, text="Generate key pair",
                   command=lambda: self._run(self._generate)).grid(
            row=4, column=1, sticky="w", padx=6, pady=10)
        self.key_out = self._output(frame, 5)

    def _pick_key_dir(self):
        path = filedialog.askdirectory()
        if path:
            self.key_dir.set(path)

    def _generate(self):
        name = self.key_name.get().strip().replace(" ", "_")
        if not name:
            raise core.ApprovalError("Enter the owner name first.")
        passphrase = self.key_pass.get() or None
        key = core.generate_key_pair()
        private_path, public_path = core.save_key_pair(
            key, self.key_dir.get(), name, passphrase)
        self._write(self.key_out, [
            ("Key pair created\n\n", ("bold", "good")),
            (f"Private key : {private_path}\n", ()),
            (f"              {'passphrase protected' if passphrase else 'NOT passphrase protected'}"
             " - keep this file secret\n", ()),
            (f"Public key  : {public_path}\n", ()),
            ("              share this file with verifiers\n\n", ()),
            (f"Fingerprint : {core.fingerprint(key.public_key())}\n", ()),
        ])
        self.sign_key.set(str(private_path))
        self.verify_pub.set(str(public_path))
        self.key_pass.set("")

    # ---- Sign tab ----------------------------------------------------------

    def _build_sign_tab(self, tabs):
        frame = ttk.Frame(tabs, padding=14)
        tabs.add(frame, text="2. Sign approval")
        self.sign_doc = tk.StringVar()
        self.sign_key = tk.StringVar()
        self.sign_name = tk.StringVar()
        self.sign_role = tk.StringVar()
        self.sign_decision = tk.StringVar(value=core.DECISIONS[0])
        self.sign_comment = tk.StringVar()

        self._file_row(frame, 0, "Document", self.sign_doc)
        self._file_row(frame, 1, "Private key", self.sign_key, PEM_TYPES)
        self._text_row(frame, 2, "Approver name", self.sign_name)
        self._text_row(frame, 3, "Role / title", self.sign_role)
        ttk.Label(frame, text="Decision").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Combobox(frame, textvariable=self.sign_decision, values=core.DECISIONS,
                     state="readonly", width=14).grid(row=4, column=1, sticky="w", padx=6)
        self._text_row(frame, 5, "Comment", self.sign_comment)

        ttk.Button(frame, text="Sign document",
                   command=lambda: self._run(self._sign)).grid(
            row=6, column=1, sticky="w", padx=6, pady=10)
        self.sign_out = self._output(frame, 7)

    def _sign(self):
        if not self.sign_doc.get() or not self.sign_key.get():
            raise core.ApprovalError("Choose a document and a private key first.")
        passphrase = None
        if core.is_private_key_encrypted(self.sign_key.get()):
            passphrase = simpledialog.askstring(
                "Passphrase", "Passphrase for the private key:", show="*", parent=self)
            if passphrase is None:
                return
        key = core.load_private_key(self.sign_key.get(), passphrase)
        record = core.sign_document(
            self.sign_doc.get(), key, self.sign_name.get(), self.sign_role.get(),
            self.sign_decision.get(), self.sign_comment.get())
        out = core.save_record(record, core.default_record_path(self.sign_doc.get()))
        self._write(self.sign_out, [
            ("Approval signed\n\n", ("bold", "good")),
            (f"Document hash (SHA-256):\n  {record['document_sha256']}\n\n", ()),
            (f"Decision : {record['decision']} by {record['signer']}\n", ()),
            (f"Signed at: {record['signed_at']}\n", ()),
            (f"Signature: {record['signature'][:56]}...\n\n", ()),
            (f"Approval record saved to:\n  {out}\n", ()),
        ])
        self.verify_doc.set(self.sign_doc.get())
        self.verify_record.set(str(out))

    # ---- Verify tab --------------------------------------------------------

    def _build_verify_tab(self, tabs):
        frame = ttk.Frame(tabs, padding=14)
        tabs.add(frame, text="3. Verify approval")
        self.verify_doc = tk.StringVar()
        self.verify_record = tk.StringVar()
        self.verify_pub = tk.StringVar()

        self._file_row(frame, 0, "Document", self.verify_doc, on_pick=self._guess_record)
        self._file_row(frame, 1, "Approval record", self.verify_record, RECORD_TYPES)
        self._file_row(frame, 2, "Public key", self.verify_pub, PEM_TYPES)

        ttk.Button(frame, text="Verify",
                   command=lambda: self._run(self._verify)).grid(
            row=3, column=1, sticky="w", padx=6, pady=10)
        self.verify_out = self._output(frame, 4)

    def _guess_record(self, document_path):
        guess = core.default_record_path(document_path)
        if guess.exists():
            self.verify_record.set(str(guess))

    def _verify(self):
        if not (self.verify_doc.get() and self.verify_record.get() and self.verify_pub.get()):
            raise core.ApprovalError("Choose a document, an approval record and a public key.")
        record = core.load_record(self.verify_record.get())
        public_key = core.load_public_key(self.verify_pub.get())
        result = core.verify_document(self.verify_doc.get(), record, public_key)

        tag = "good" if result.valid else "bad"
        parts = [(result.summary() + "\n\n", ("bold", tag))]
        for check in result.checks:
            check_tag = "good" if check.passed else "bad"
            parts.append((f"[{'PASS' if check.passed else 'FAIL'}] {check.name}\n", (check_tag,)))
            parts.append((f"    {check.detail}\n", ()))
        if result.valid and record.get("comment"):
            parts.append((f"\nComment: {record['comment']}\n", ()))
        self._write(self.verify_out, parts)


if __name__ == "__main__":
    App().mainloop()
