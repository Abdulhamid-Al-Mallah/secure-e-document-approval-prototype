/*
 * Page logic. All cryptography is in core.js (window.EDoc); this file wires up
 * the steps, file drop zones, form checks and result cards.
 */
(function () {
  "use strict";

  const core = window.EDoc;
  const $ = (id) => document.getElementById(id);
  const decodeText = (bytes) => new TextDecoder().decode(bytes);
  const encodeText = (text) => new TextEncoder().encode(text);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const SAMPLE_NAME = "purchase_request.txt";
  const SAMPLE_TEXT =
    "PURCHASE REQUEST\n" +
    "Reference : PR-2026-0142\n" +
    "Date      : 2026-12-08\n\n" +
    "Requested by : Omar Saleh, IT Department\n" +
    "Item         : 10 laptops for the IT training lab\n" +
    "Supplier     : Northwind Computers\n" +
    "Amount       : 8,500.00 USD\n" +
    "Budget line  : IT-EQUIP-Q4\n\n" +
    "Justification:\n" +
    "The current lab machines are seven years old and cannot run the\n" +
    "software required for next term's courses.\n\n" +
    "Approval required from: Finance Manager\n";

  // ======================================================================
  // Small DOM and formatting helpers
  // ======================================================================

  /** h("div", {class: "x", onclick: fn}, child, "text", ...) */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value == null || value === false) continue;
      if (key === "class") el.className = value;
      else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat()) {
      if (child == null || child === false) continue;
      el.append(child instanceof Node ? child : String(child));
    }
    return el;
  }

  function icon(id, cls) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("aria-hidden", "true");
    if (cls) svg.setAttribute("class", cls);
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", "#" + id);
    svg.append(use);
    return svg;
  }

  function formatSize(n) {
    if (n < 1024) return `${n} bytes`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function formatDate(iso) {
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }

  const shortHash = (hex) => (hex && hex.length > 24 ? `${hex.slice(0, 12)}…${hex.slice(-8)}` : hex);
  const sleep = (ms) => new Promise((r) => setTimeout(r, reducedMotion ? 0 : ms));

  let toastTimer;
  function toast(message) {
    const el = $("toast");
    el.textContent = message;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 2200);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (err) {
      const area = h("textarea", { style: "position:fixed;opacity:0" });
      area.value = text;
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    toast("Copied to clipboard");
  }

  /** A value in monospace with a copy button. Shows `display`, copies `value`. */
  function copyable(value, display, label) {
    return h("span", { class: "copyable" },
      h("span", { class: "mono", title: value }, display || value),
      h("button", {
        type: "button", class: "icon-btn", "aria-label": `Copy ${label}`, title: `Copy ${label}`,
        onclick: () => copyText(value),
      }, icon("i-copy")));
  }

  function kv(rows) {
    return h("dl", { class: "kv" }, rows.filter(Boolean).flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  }

  function pill(text, level, iconId) {
    return h("span", { class: `pill ${level}` }, iconId ? icon(iconId) : null, text);
  }

  function decisionPill(decision) {
    return decision === "APPROVED"
      ? pill("APPROVED", "good", "i-check")
      : pill(String(decision), "bad", "i-x");
  }

  function notice(level, iconId, ...content) {
    return h("div", { class: `notice ${level}` }, icon(iconId), h("div", null, ...content));
  }

  function card(level, iconId, title, subtitle, body, foot) {
    return h("div", { class: `card ${level}` },
      h("div", { class: "banner" },
        h("div", { class: "banner-icon" }, icon(iconId)),
        h("div", null, h("h3", null, title), subtitle ? h("p", null, subtitle) : null)),
      body && body.length ? h("div", { class: "card-body" }, body) : null,
      foot && foot.length ? h("div", { class: "card-foot" }, foot) : null);
  }

  /** Put content in a result box and bring it into view. */
  function showResult(box, content) {
    box.replaceChildren(content);
    box.focus({ preventScroll: true });
    box.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "nearest" });
  }

  function showError(box, title, err) {
    const known = err instanceof core.ApprovalError;
    if (!known) console.error(err);
    showResult(box, h("div", { class: "alert", role: "alert" },
      icon("i-alert"),
      h("div", null, h("strong", null, title),
        h("span", null, known ? err.message : `Something went wrong: ${err.message}`))));
  }

  function downloadButton(fileName, text, label, onDone) {
    const button = h("button", { type: "button", class: "btn small" }, icon("i-download"), h("span", null, label));
    button.addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
      const a = h("a", { href: url, download: fileName });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      button.classList.add("done");
      button.replaceChildren(icon("i-check"), h("span", null, "Downloaded"));
      if (onDone) onDone();
    });
    return button;
  }

  async function busy(button, workingText, action) {
    const label = button.querySelector("span");
    const original = label.textContent;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    label.textContent = workingText;
    try {
      await action();
    } finally {
      button.disabled = false;
      button.removeAttribute("aria-busy");
      label.textContent = original;
    }
  }

  // ----- field errors ----------------------------------------------------

  function fieldError(input, message) {
    const err = $(input.id + "-err");
    input.setAttribute("aria-invalid", "true");
    if (err) {
      err.textContent = message;
      err.hidden = false;
    }
    return input;
  }

  function clearFieldError(input) {
    input.removeAttribute("aria-invalid");
    const err = $(input.id + "-err");
    if (err) err.hidden = true;
  }

  document.querySelectorAll("input, textarea").forEach((el) =>
    el.addEventListener("input", () => clearFieldError(el)));

  // Show / hide passphrase buttons
  document.querySelectorAll(".reveal").forEach((button) => {
    button.addEventListener("click", () => {
      const input = button.parentElement.querySelector("input");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.setAttribute("aria-pressed", String(show));
      button.setAttribute("aria-label", show ? "Hide passphrase" : "Show passphrase");
      button.replaceChildren(icon(show ? "i-eye-off" : "i-eye"));
    });
  });

  // ======================================================================
  // Steps (tabs)
  // ======================================================================

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const tabName = (tab) => tab.id.replace("tab-", "");

  function showTab(tab, focusPanel) {
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute("aria-selected", String(selected));
      t.tabIndex = selected ? 0 : -1;
      $(t.getAttribute("aria-controls")).hidden = !selected;
    }
    history.replaceState(null, "", "#" + tabName(tab));
    if (focusPanel) {
      const panel = $(tab.getAttribute("aria-controls"));
      panel.focus({ preventScroll: true });
      window.scrollTo({ top: 0, behavior: reducedMotion ? "auto" : "smooth" });
    }
  }

  const goTo = (name) => showTab($("tab-" + name), true);
  const markDone = (name) => $("tab-" + name).classList.add("done");

  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => showTab(tab));
    tab.addEventListener("keydown", (e) => {
      let next = null;
      if (e.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
      if (e.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
      if (e.key === "Home") next = tabs[0];
      if (e.key === "End") next = tabs[tabs.length - 1];
      if (!next) return;
      e.preventDefault();
      showTab(next);
      next.focus();
    });
  });

  const initial = tabs.find((t) => "#" + tabName(t) === location.hash) || tabs[0];
  showTab(initial);

  // ======================================================================
  // File drop zones
  // ======================================================================

  const slots = {}; // id -> {name, bytes, tag, kind, hash, record, publicKey, fp}
  const zones = {}; // id -> {el, msg, input, label, iconId, hint}
  const PANEL_SLOTS = {
    sign: ["signDoc", "signKey"],
    verify: ["verifyDoc", "verifyRecord", "verifyPub"],
  };
  const ROUTES = {
    sign: { document: "signDoc", record: "signDoc", privateKey: "signKey", publicKey: "signKey" },
    verify: { document: "verifyDoc", record: "verifyRecord", publicKey: "verifyPub", privateKey: "verifyPub" },
  };
  const panelOf = (id) => (id.startsWith("sign") ? "sign" : "verify");

  /** What kind of file is this, judging by its content? */
  function classify(name, bytes) {
    const head = decodeText(bytes.subarray(0, 4096));
    if (/-----BEGIN (ENCRYPTED |RSA )?PRIVATE KEY-----/.test(head)) return "privateKey";
    if (/-----BEGIN (RSA )?PUBLIC KEY-----/.test(head)) return "publicKey";
    if (/\.json$/i.test(name)) {
      try {
        const data = JSON.parse(decodeText(bytes));
        if (data && typeof data === "object" && "signature" in data) return "record";
      } catch (err) { /* not a record */ }
    }
    return "document";
  }

  async function readFile(file) {
    return new Uint8Array(await file.arrayBuffer());
  }

  async function setSlot(id, name, bytes, tag) {
    const slot = { name, bytes, tag, kind: classify(name, bytes) };
    if (slot.kind === "document" || id.endsWith("Doc")) slot.hash = await core.hashBytes(bytes);
    slots[id] = slot;
    zones[id].el.classList.remove("missing");
    await refreshPanel(panelOf(id));
  }

  async function clearSlot(id) {
    delete slots[id];
    await refreshPanel(panelOf(id));
    zones[id].el.querySelector("button").focus();
  }

  /** Work out the message shown under each drop zone. Returns {level, text}. */
  async function statusFor(id) {
    const slot = slots[id];
    if (!slot) return null;

    switch (id) {
      case "signDoc":
        if (slot.kind === "record") return { level: "warn", text: "This looks like an approval record, not a document. Sign the original document." };
        if (slot.kind !== "document") return { level: "warn", text: "This looks like a key file, not a document." };
        return { level: "info", text: `SHA-256 ${shortHash(slot.hash)}` };

      case "signKey": {
        if (slot.kind === "publicKey") return { level: "error", text: "This is a public key. Signing needs the private key (…_private.pem)." };
        if (slot.kind !== "privateKey") return { level: "error", text: "This is not a key file. Choose the …_private.pem file." };
        return core.isPrivateKeyEncrypted(decodeText(slot.bytes))
          ? { level: "ok", text: "Passphrase protected: enter the passphrase below." }
          : { level: "ok", text: "Private key ready (not passphrase protected)." };
      }

      case "verifyDoc": {
        const rec = slots.verifyRecord && slots.verifyRecord.record;
        if (rec && rec.document_name !== slot.name) {
          return { level: "warn", text: `The record is for “${rec.document_name}”. Fine if the file was renamed.` };
        }
        return { level: "info", text: `SHA-256 ${shortHash(slot.hash)}` };
      }

      case "verifyRecord":
        try {
          slot.record = slot.record || core.parseRecord(decodeText(slot.bytes));
        } catch (err) {
          return { level: "error", text: err.message };
        }
        return {
          level: "ok",
          text: `${slot.record.decision === "APPROVED" ? "Approval" : "Rejection"} by ${slot.record.signer}, ${formatDate(slot.record.signed_at)}`,
        };

      case "verifyPub": {
        if (slot.kind === "privateKey") {
          return { level: "error", text: "This is a PRIVATE key. Never share it. Verifying needs the signer's public key (…_public.pem)." };
        }
        if (!slot.publicKey) {
          try {
            slot.publicKey = await core.loadPublicKey(decodeText(slot.bytes));
            slot.fp = await core.fingerprint(slot.publicKey);
          } catch (err) {
            return { level: "error", text: err.message };
          }
        }
        const rec = slots.verifyRecord && slots.verifyRecord.record;
        if (rec && rec.public_key_fingerprint !== slot.fp) {
          return { level: "warn", text: "This key's fingerprint differs from the one in the record: it is probably the wrong key." };
        }
        return { level: "info", text: `Fingerprint ${shortHash(slot.fp)}` };
      }
    }
    return null;
  }

  async function refreshPanel(panel) {
    for (const id of PANEL_SLOTS[panel]) {
      zones[id].status = await statusFor(id);
      renderZone(id);
    }
    if (panel === "sign") {
      const key = slots.signKey;
      const needsPass = !!key && key.kind === "privateKey" && core.isPrivateKeyEncrypted(decodeText(key.bytes));
      const field = $("sign-pass-field");
      if (field.hidden === needsPass) $("sign-pass").value = "";
      field.hidden = !needsPass;
    }
  }

  function renderZone(id) {
    const z = zones[id];
    const slot = slots[id];
    const status = z.status;
    z.el.className = "drop" + (slot ? " filled" : "") + (slot && status ? " " + status.level : "") +
      (z.el.classList.contains("missing") && !slot ? " missing" : "");

    if (!slot) {
      z.el.replaceChildren(
        h("button", {
          type: "button", class: "drop-empty",
          "aria-label": `${z.label}: no file chosen. Choose a file.`,
          onclick: () => z.input.click(),
        },
          icon(z.iconId),
          h("strong", null, "Drop a file or ", h("u", null, "browse")),
          h("small", null, z.hint)),
        z.input);
    } else {
      const details = [formatSize(slot.bytes.length), slot.tag].filter(Boolean).join(" · ");
      z.el.replaceChildren(
        h("div", { class: "file" },
          icon(status && status.level === "error" ? "i-alert" : z.iconId),
          h("div", { class: "file-meta" },
            h("strong", { title: slot.name }, slot.name),
            h("small", null, details)),
          h("div", { class: "file-actions" },
            h("button", {
              type: "button", class: "icon-btn", title: "Choose another file",
              "aria-label": `Replace ${z.label.toLowerCase()} (${slot.name})`, onclick: () => z.input.click(),
            }, icon("i-upload")),
            h("button", {
              type: "button", class: "icon-btn", title: "Remove",
              "aria-label": `Remove ${z.label.toLowerCase()} (${slot.name})`, onclick: () => clearSlot(id),
            }, icon("i-x")))),
        z.input);
    }

    if (status) {
      const iconId = { ok: "i-check", warn: "i-alert", error: "i-alert", info: "i-info" }[status.level];
      z.msg.className = `slot-msg ${status.level}`;
      z.msg.replaceChildren(icon(iconId), h("span", null, status.text));
      z.msg.hidden = false;
    } else if (!z.el.classList.contains("missing")) {
      z.msg.hidden = true;
    }
  }

  /** Sort several dropped files into the panel's drop zones by their content. */
  async function routeFiles(panel, files) {
    let placed = 0;
    for (const file of files) {
      const bytes = await readFile(file);
      const id = ROUTES[panel][classify(file.name, bytes)];
      await setSlot(id, file.name, bytes);
      placed++;
    }
    if (placed > 1) toast(`${placed} files sorted into place`);
  }

  for (const el of document.querySelectorAll(".drop")) {
    const id = el.dataset.slot;
    const labelEl = $("lbl-" + id);
    const input = h("input", { type: "file", accept: el.dataset.accept, tabindex: "-1", "aria-hidden": "true" });
    const msg = h("p", { class: "slot-msg", id: "msg-" + id, "aria-live": "polite", hidden: true });
    el.after(msg);
    zones[id] = {
      el, msg, input,
      label: labelEl.firstChild.textContent.trim(),
      iconId: el.dataset.icon,
      hint: el.dataset.hint,
      status: null,
    };

    input.addEventListener("change", async () => {
      const file = input.files[0];
      input.value = ""; // so picking the same (edited) file again still triggers a change
      if (file) await setSlot(id, file.name, await readFile(file));
    });

    el.addEventListener("dragover", (e) => { e.preventDefault(); el.classList.add("drag"); });
    el.addEventListener("dragleave", () => el.classList.remove("drag"));
    el.addEventListener("drop", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      el.classList.remove("drag");
      document.querySelectorAll(".panel.drag").forEach((p) => p.classList.remove("drag"));
      dragDepth = 0;
      const files = Array.from(e.dataTransfer.files);
      if (files.length === 1) await setSlot(id, files[0].name, await readFile(files[0]));
      else if (files.length > 1) await routeFiles(panelOf(id), files);
    });
    renderZone(id);
  }

  // Dropping anywhere on the Sign or Verify panel sorts the files into place.
  let dragDepth = 0;
  for (const panel of ["sign", "verify"]) {
    const el = $("panel-" + panel);
    el.addEventListener("dragenter", (e) => { e.preventDefault(); dragDepth++; el.classList.add("drag"); });
    el.addEventListener("dragleave", () => { if (--dragDepth <= 0) { dragDepth = 0; el.classList.remove("drag"); } });
    el.addEventListener("dragover", (e) => e.preventDefault());
    el.addEventListener("drop", async (e) => {
      e.preventDefault();
      dragDepth = 0;
      el.classList.remove("drag");
      await routeFiles(panel, Array.from(e.dataTransfer.files));
    });
  }
  // Never let a dropped file replace the page.
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  /** Check required drop zones; returns the first problem zone or null. */
  function checkZones(ids, names) {
    let first = null;
    ids.forEach((id, i) => {
      const z = zones[id];
      if (!slots[id]) {
        z.el.classList.add("missing");
        z.status = null;
        z.msg.className = "slot-msg error";
        z.msg.replaceChildren(icon("i-alert"), h("span", null, `Choose ${names[i]}.`));
        z.msg.hidden = false;
        renderZone(id);
        first = first || z;
      } else if (z.status && z.status.level === "error") {
        first = first || z;
      }
    });
    if (first) first.el.querySelector("button").focus();
    return first;
  }

  // ======================================================================
  // 1. Keys
  // ======================================================================

  let unsavedPrivateKey = false;
  window.addEventListener("beforeunload", (e) => {
    if (unsavedPrivateKey) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  $("keys-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const box = $("keys-out");
    const button = e.currentTarget.querySelector('button[type="submit"]');
    const ownerInput = $("key-name");
    const owner = ownerInput.value.trim();
    const pass = $("key-pass").value;

    if (!owner) return fieldError(ownerInput, "Enter the name of the person who will sign.").focus();
    if (pass !== $("key-pass2").value) {
      return fieldError($("key-pass2"), "The two passphrases are different.").focus();
    }

    busy(button, "Generating…", async () => {
      try {
        const fileBase = owner.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "_").replace(/^_+|_+$/g, "") || "key";
        const keys = await core.generateKeyPair();
        const privatePem = await core.privateKeyToPem(keys.privateKey, pass || null);
        const publicPem = await core.publicKeyToPem(keys.publicKey);
        const fp = await core.fingerprint(keys.publicKey);
        const privateName = `${fileBase}_private.pem`;
        const publicName = `${fileBase}_public.pem`;
        unsavedPrivateKey = true;

        showResult(box, card("good", "i-check", `Key pair created for ${owner}`,
          "Download both files now. This page forgets them when you close or reload it.",
          [
            pass ? null : notice("warn", "i-alert",
              h("strong", null, "No passphrase. "),
              `Anyone who gets a copy of the private key file can sign as ${owner}.`),
            h("div", { class: "downloads" },
              h("div", { class: "download secret" },
                h("div", { class: "download-head" }, icon("i-key"), h("strong", null, "Private key"), pill("Keep secret", "warn")),
                h("span", { class: "file-name" }, privateName),
                h("p", null, "Signs approvals. Store it somewhere safe and never send it to anyone."),
                downloadButton(privateName, privatePem, "Download", () => { unsavedPrivateKey = false; })),
              h("div", { class: "download" },
                h("div", { class: "download-head" }, icon("i-check-shield"), h("strong", null, "Public key"), pill("Share", "neutral")),
                h("span", { class: "file-name" }, publicName),
                h("p", null, "Checks signatures. Give it to anyone who needs to verify your approvals."),
                downloadButton(publicName, publicPem, "Download"))),
            kv([
              ["Key fingerprint", copyable(fp, shortHash(fp), "fingerprint")],
              ["Passphrase", pass ? "Yes" : "No"],
            ]),
          ],
          [
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn primary", onclick: () => goTo("sign") },
              h("span", null, "Next: sign a document"), icon("i-arrow")),
          ]));

        await setSlot("signKey", privateName, encodeText(privatePem), "from step 1");
        await setSlot("verifyPub", publicName, encodeText(publicPem), "from step 1");
        if (!$("sign-name").value) $("sign-name").value = owner;
        $("key-pass").value = "";
        $("key-pass2").value = "";
        markDone("keys");
      } catch (err) {
        showError(box, "Could not create the keys", err);
      }
    });
  });

  // ======================================================================
  // 2. Sign
  // ======================================================================

  $("use-sample").addEventListener("click", () => setSlot("signDoc", SAMPLE_NAME, encodeText(SAMPLE_TEXT), "sample"));

  $("sign-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const box = $("sign-out");
    const button = e.currentTarget.querySelector('button[type="submit"]');

    if (checkZones(["signDoc", "signKey"], ["the document to sign", "your private key"])) return;
    const passInput = $("sign-pass");
    const needsPass = !$("sign-pass-field").hidden;
    if (needsPass && !passInput.value) {
      passInput.setAttribute("aria-invalid", "true");
      return passInput.focus();
    }
    const nameInput = $("sign-name");
    if (!nameInput.value.trim()) return fieldError(nameInput, "Enter the approver's name.").focus();

    busy(button, "Signing…", async () => {
      const doc = slots.signDoc;
      try {
        const keys = await core.loadPrivateKey(decodeText(slots.signKey.bytes), needsPass ? passInput.value : null);
        const record = await core.signDocument(doc.bytes, doc.name, keys, {
          signer: nameInput.value,
          role: $("sign-role").value,
          decision: document.querySelector('input[name="decision"]:checked').value,
          comment: $("sign-comment").value,
        });
        const recordName = core.defaultRecordName(doc.name);
        const json = core.recordToJson(record);
        const approved = record.decision === "APPROVED";

        showResult(box, card("good", "i-check", approved ? "Approval signed" : "Rejection signed",
          `“${doc.name}” ${approved ? "approved" : "rejected"} by ${record.signer}${record.role ? `, ${record.role}` : ""}.`,
          [
            kv([
              ["Decision", decisionPill(record.decision)],
              ["Signed at", h("span", { title: record.signed_at + " (UTC)" }, formatDate(record.signed_at))],
              ["Document SHA-256", copyable(record.document_sha256, shortHash(record.document_sha256), "document hash")],
              record.comment ? ["Comment", record.comment] : null,
            ]),
            notice("info", "i-info",
              "To let someone check this, send them three files: the document, the approval record, and your public key. ",
              h("strong", null, "Never send your private key.")),
          ],
          [
            downloadButton(recordName, json, `Download ${recordName}`),
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn ghost", onclick: () => goTo("verify") },
              h("span", null, "Verify it now"), icon("i-arrow")),
          ]));

        passInput.value = "";
        await setSlot("verifyDoc", doc.name, doc.bytes, "from step 2");
        await setSlot("verifyRecord", recordName, encodeText(json), "from step 2");
        markDone("sign");
      } catch (err) {
        if (/passphrase/i.test(err.message)) passInput.setAttribute("aria-invalid", "true");
        showError(box, "Could not sign the document", err);
      }
    });
  });

  // ======================================================================
  // 3. Verify
  // ======================================================================

  const CHECK_TEXT = {
    "Document integrity": [
      "The document is exactly the one that was signed.",
      "The document has been changed since it was signed, or it is a different file.",
    ],
    "Public key identity": [
      "This public key is the one named in the record.",
      "This is not the public key that signed the record. Check you have the right signer's key.",
    ],
    "Signature": [
      "The record was signed with the matching private key and has not been edited.",
      "The record was edited after signing, or it was signed with a different key.",
    ],
  };

  function renderChecks(result, documentHash) {
    return h("ul", { class: "checks" }, result.checks.map((c) =>
      h("li", { class: `check ${c.passed ? "pass" : "fail"}` },
        h("span", { class: "check-icon" }, icon(c.passed ? "i-check" : "i-x")),
        h("div", null,
          h("strong", null, c.name),
          h("span", null, (CHECK_TEXT[c.name] || [c.detail, c.detail])[c.passed ? 0 : 1]),
          !c.passed && c.name === "Document integrity" && documentHash
            ? h("div", { class: "hashes" }, kv([
                ["Signed", h("span", { class: "mono" }, result.record.document_sha256)],
                ["Now", h("span", { class: "mono" }, documentHash)],
              ]))
            : null))));
  }

  function recordDetails(record) {
    return kv([
      ["Document", record.document_name],
      ["Decision", decisionPill(record.decision)],
      ["Signed by", record.signer + (record.role ? `, ${record.role}` : "")],
      ["Signed at", h("span", { title: record.signed_at + " (UTC)" }, formatDate(record.signed_at))],
      record.comment ? ["Comment", record.comment] : null,
      ["Algorithm", record.algorithm],
      ["Document SHA-256", copyable(String(record.document_sha256), shortHash(String(record.document_sha256)), "document hash")],
      ["Key fingerprint", copyable(String(record.public_key_fingerprint), shortHash(String(record.public_key_fingerprint)), "fingerprint")],
    ]);
  }

  $("verify-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const box = $("verify-out");
    const button = e.currentTarget.querySelector('button[type="submit"]');
    if (checkZones(["verifyDoc", "verifyRecord", "verifyPub"],
                   ["the signed document", "the approval record", "the signer's public key"])) return;

    busy(button, "Verifying…", async () => {
      try {
        const doc = slots.verifyDoc;
        const record = core.parseRecord(decodeText(slots.verifyRecord.bytes));
        const publicKey = await core.loadPublicKey(decodeText(slots.verifyPub.bytes));
        const result = await core.verifyDocument(doc.bytes, record, publicKey);

        if (result.valid) {
          const approved = record.decision === "APPROVED";
          showResult(box, card("good", "i-check", approved ? "Genuine approval" : "Genuine rejection",
            h("span", null, `“${doc.name}” was ${approved ? "approved" : "rejected"} by `,
              h("strong", null, record.signer), record.role ? `, ${record.role},` : "",
              ` on ${formatDate(record.signed_at)}.`),
            [
              record.comment ? notice("info", "i-info", h("strong", null, "Comment: "), record.comment) : null,
              h("p", { class: "section-title" }, "Checks"),
              renderChecks(result, doc.hash),
              h("details", { class: "more" }, h("summary", null, "Record details"), recordDetails(record)),
            ]));
          markDone("verify");
        } else {
          const failed = result.checks.filter((c) => !c.passed).length;
          showResult(box, card("bad", "i-x", "Not valid: do not trust this approval",
            `${failed} of ${result.checks.length} checks failed. The details below are what the record claims, not facts.`,
            [
              h("p", { class: "section-title" }, "Checks"),
              renderChecks(result, doc.hash),
              h("details", { class: "more" }, h("summary", null, "What the record claims"), recordDetails(record)),
            ]));
        }
      } catch (err) {
        showError(box, "Could not verify", err);
      }
    });
  });

  // ======================================================================
  // Demo
  // ======================================================================

  $("demo-run").addEventListener("click", (e) => {
    const list = $("demo-out");
    list.replaceChildren();
    busy(e.currentTarget, "Running…", async () => {
      const add = (cls, dot, title, ...body) => {
        const item = h("li", { class: `tl-item ${cls}` },
          h("div", { class: "tl-dot" }, dot),
          h("div", { class: "tl-content" }, h("h3", null, title), ...body));
        list.append(item);
        return item;
      };
      const mono = (t) => h("span", { class: "mono" }, t);

      const docText =
        "PURCHASE REQUEST PR-2026-0142\n" +
        "Item: 10 laptops for the IT lab\n" +
        "Amount: 8,500.00 USD\n" +
        "Requested by: Omar Saleh\n";
      const doc = encodeText(docText);
      const docName = "purchase_request.txt";

      try {
        const alice = await core.generateKeyPair();
        add("", "1", "Alice creates her key pair",
          h("p", null, "Public key fingerprint ", mono(shortHash(await core.fingerprint(alice.publicKey)))));
        await sleep(350);

        add("", "2", "The purchase request is hashed",
          h("p", null, "SHA-256 ", mono(shortHash(await core.hashBytes(doc))),
            ". Changing even one character gives a completely different hash."));
        await sleep(350);

        const record = await core.signDocument(doc, docName, alice, {
          signer: "Alice Khan", role: "Finance Manager", decision: "APPROVED", comment: "Within the Q4 budget.",
        });
        add("", "3", "Alice signs her approval with her private key",
          h("p", null, "Signature ", mono(record.signature.slice(0, 28) + "…")));
        await sleep(350);

        const ok = await core.verifyDocument(doc, record, alice.publicKey);
        add(ok.valid ? "ok" : "", icon("i-check"),
          ["Bob verifies it with Alice's public key ", pill(ok.valid ? "Valid" : "Invalid", ok.valid ? "good" : "bad")],
          h("p", null, "All three checks pass, so the approval is genuine."));
        await sleep(500);

        const attacks = [
          {
            title: "Attack: someone changes the amount to 85,000.00",
            run: () => core.verifyDocument(encodeText(docText.replace("8,500.00", "85,000.00")), record, alice.publicKey),
          },
          {
            title: "Attack: someone edits the record to say Mallory approved",
            run: () => core.verifyDocument(doc, { ...record, signer: "Mallory Vance" }, alice.publicKey),
          },
          {
            title: "Attack: Mallory signs as “Alice Khan” with her own key",
            run: async () => {
              const mallory = await core.generateKeyPair();
              const fake = await core.signDocument(doc, docName, mallory, { signer: "Alice Khan", role: "Finance Manager" });
              return core.verifyDocument(doc, fake, alice.publicKey);
            },
          },
        ];

        let caught = 0;
        for (const attack of attacks) {
          const item = add("attack", icon("i-alert"), attack.title, h("p", null, "Verifying…"));
          await sleep(300);
          const result = await attack.run();
          const failedNames = result.checks.filter((c) => !c.passed).map((c) => c.name);
          if (!result.valid) {
            caught++;
            item.className = "tl-item caught";
            item.querySelector(".tl-dot").replaceChildren(icon("i-check"));
            item.querySelector("h3").replaceChildren(attack.title + " ", pill("Caught", "good"));
            item.querySelector("p").replaceChildren("Failed check: ", h("strong", null, failedNames.join(", ")));
          } else {
            item.querySelector("h3").replaceChildren(attack.title + " ", pill("Not caught", "bad"));
            item.querySelector("p").textContent = "The approval still looked valid.";
          }
          await sleep(350);
        }

        list.append(h("li", { class: "tl-summary" },
          caught === attacks.length
            ? "All three attacks were detected. Only Alice's private key can produce a valid approval, and only for the exact document she signed."
            : `${caught} of ${attacks.length} attacks were detected.`));
      } catch (err) {
        list.append(h("li", null, h("div", { class: "alert", role: "alert" }, icon("i-alert"),
          h("div", null, h("strong", null, "The demo stopped"), h("span", null, err.message)))));
      }
    });
  });
})();
