/** First-run and gate screens: pledge, unlock, create vault, Emergency Kit, daemon down. */
import { h, replace } from "./dom.js";
import { ApiError, call, initVault, openUrl, quickUnlock, quickUnlockInfo, signPledge, startService } from "./api.js";
import { S, cta, btn, errText, field, mug, simpleBar, toast, eyebrow } from "./view.js";
import { buyCoffee } from "./coffee.js";
import type { Kit } from "./types.js";

const SOURCE = "https://github.com/aivorynet/warden";
const PLEDGE_TEXT = "Deal: if Warden saves me from one expired token, Paul gets a coffee.";

export function pledge(root: HTMLElement): void {
  const info = S.coffee;
  const device = S.app?.status ? S.app.status.device_id.slice(-8).toUpperCase() : (S.app?.computer_name?.toUpperCase() || "THIS DEVICE");
  const signed = h("span", {});
  const err = h("div", { class: "err", role: "alert" });
  const go = cta(
    "Deal. Let's go",
    async () => {
      try {
        if (!S.app?.vault_exists) {
          S.firstRunPledged = true;
          S.go("init");
          return;
        }
        await signPledge();
        await S.refresh();
        S.go("unlock");
      } catch (e) {
        err.textContent = errText(e);
      }
    },
    { disabled: true },
  );
  const hint = h("p", { class: "hint", id: "pledge-hint" }, "The button stays off until you tick the box on the ticket.");
  const box = h("input", {
    type: "checkbox",
    "aria-describedby": "pledge-hint",
    onchange: () => {
      go.disabled = !box.checked;
      hint.hidden = box.checked;
      const d = new Date();
      const p = (n: number) => String(n).padStart(2, "0");
      signed.textContent = box.checked ? `you · ${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}` : "";
    },
  });
  replace(
    root,
    simpleBar(null),
    h(
      "div",
      { class: "pledge" },
      h(
        "main",
        {},
        S.app?.vault_exists ? null : eyebrow("STEP 1 OF 4"),
        h("h1", { class: "disp" }, "Free to rotate."),
        h("span", { class: "tag" }, "ONE COFFEE A YEAR."),
        h("p", {}, "Warden is free and open source. Every feature, no trial."),
        h("p", {}, "The deal: you buy Paul one coffee a year, after Warden saves you from an expired token. You pay what you want."),
        h("p", { class: "hint" }, "Warden cannot see a payment. It trusts you, and it never stops a rotation."),
        h("div", { class: "acts" }, go, btn("Buy a coffee", () => void buyCoffee()), h("a", { href: SOURCE, onclick: (e: Event) => { e.preventDefault(); void openUrl(SOURCE); } }, "Read the source first")),
        hint,
        err,
      ),
      // The rows use "tk", not "tr": the tray style sheet owns the class "tr".
      h(
        "aside",
        { class: "ticket", "aria-label": "Key ticket" },
        h("div", { class: "stripe", "aria-hidden": "true" }),
        h("div", { class: "hd" }, h("b", {}, "KEY TICKET"), h("span", {}, `NO. ${info?.ticket || "AIVW-2026-0000"}`)),
        h("div", { class: "tk" }, h("span", {}, "DEVICE"), h("b", {}, device)),
        h("div", { class: "tk" }, h("span", {}, "GUARDS"), h("span", { class: "sans" }, "tokens, API keys, .env files")),
        h("div", { class: "tk" }, h("span", {}, "CHARGE NOW"), h("span", { class: "zero" }, "0.00")),
        h("div", { class: "perf", "aria-hidden": "true" }),
        h("div", { class: "cp" }, h("span", {}, "COFFEE COUPON · ONCE A YEAR"), mug()),
        h("label", {}, box, h("span", {}, PLEDGE_TEXT)),
        h("span", { class: "price" }, "PAY WHAT YOU WANT · €5 SUGGESTED"),
        h("div", { class: "sign" }, h("span", {}, "SIGNED"), signed),
      ),
    ),
  );
}

/** The last 5 letters and digits of a Secret Key, without dashes, spaces or case. Zero and one
 * look-alikes count as 0 and 1, as in the unlock parser (the key has no O, I, L or U). */
const keyTail = (k: string): string =>
  k
    .toUpperCase()
    .replace(/[OØø∅Θ]/g, "0")
    .replace(/[IL|]/g, "1")
    .replace(/[^A-Z0-9]/g, "")
    .slice(-5);

/** The Emergency Kit as a page to print: Secret Key, a blank line for the password, vault id. */
export function kitCard(kit: Kit): HTMLElement {
  return h(
    "aside",
    { class: "kit", "aria-label": "Emergency Kit" },
    h("div", { class: "hd" }, h("h2", {}, "Emergency Kit"), h("span", { class: "mono steel" }, "KEEP OFFLINE")),
    h("div", { class: "sk" }, h("span", { class: "k" }, "SECRET KEY"), h("span", { class: "v" }, kit.secret_key), h("span", { class: "hint" }, "0 is the digit zero. The key has no letters O, I, L or U.")),
    h("div", { class: "f" }, h("span", { class: "k" }, "MASTER PASSWORD"), h("span", { class: "blank" })),
    h("div", { class: "f" }, h("span", { class: "k" }, "VAULT ID"), h("span", { class: "v" }, kit.vault)),
  );
}

/** "I stored it" removes the only copy of the Secret Key. It needs proof: the last 5 characters. */
function kitProof(kit: Kit, done: () => void): HTMLElement[] {
  const want = keyTail(kit.secret_key);
  const stored = cta("I stored it", () => done(), { disabled: true });
  const proofErr = h("p", { class: "err", role: "status" });
  const proof = h("input", {
    class: "mono", id: "kit-proof", spellcheck: false, autocomplete: "off", maxLength: 12, placeholder: "last 5 characters",
    oninput: () => {
      const got = keyTail(proof.value);
      stored.disabled = got !== want || want.length < 5;
      proofErr.textContent = got.length >= 5 && got !== want ? "These are not the last 5 characters. Look at the end of the key." : "";
    },
  });
  return [h("label", { class: "field", for: "kit-proof" }, "LAST 5 CHARACTERS OF THE SECRET KEY", proof), proofErr, stored];
}

function unlockForm(): HTMLElement {
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  const sk = h("input", { class: "mono", spellcheck: false, autocomplete: "off" });
  // On a known device the password alone opens the vault: the Secret Key is in the OS keychain.
  const known = !!S.app?.status?.secret_key_stored;
  const skField = field("SECRET KEY", sk);
  skField.hidden = known;
  const useKey = known
    ? h("button", { type: "button", class: "link", onclick: () => { skField.hidden = false; sk.focus(); useKey?.remove(); } }, "Use my Secret Key")
    : null;
  const stay = h("input", { type: "checkbox", checked: true });
  const err = h("div", { class: "err", role: "alert" });
  // The quick unlock button shows only when the setting is on and the OS check exists.
  const quickBox = h("div", { class: "acts" });
  quickBox.hidden = true;
  void (async () => {
    try {
      const [cur, info] = await Promise.all([call({ type: "get_settings" }), quickUnlockInfo()]);
      if (!cur["quick_unlock"] || !info.available) return;
      const label = info.label === "Windows Hello" || info.label === "Touch ID" ? info.label : "system login";
      quickBox.hidden = false;
      quickBox.append(
        cta(`Unlock with ${label}`, async () => {
          err.textContent = "";
          try {
            await quickUnlock();
            await S.refresh();
            S.go("tokens");
          } catch (ex) {
            err.textContent = `${errText(ex)} Use your password instead.`;
          }
        }),
      );
    } catch { /* no quick unlock: the password form stays */ }
  })();
  return h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.textContent = "";
        try {
          const key = sk.value.trim();
          await call(key ? { type: "unlock", password: pw.value, secret_key: key } : { type: "unlock", password: pw.value });
          pw.value = "";
          sk.value = "";
          const cur = await call({ type: "get_settings" });
          if (cur["keychain_cache"] !== stay.checked) await call({ type: "set_settings", settings: { default_interval: cur["default_interval"], coffee_reminder: cur["coffee_reminder"], keychain_cache: stay.checked, quick_unlock: stay.checked && cur["quick_unlock"] } });
          await S.refresh();
          S.go("tokens");
        } catch (ex) {
          if (ex instanceof ApiError && ex.code === "secret_key_needed") {
            skField.hidden = false;
            useKey?.remove();
            sk.required = true;
            sk.focus();
            err.textContent = "This device does not know your Secret Key yet. Type it once from your Emergency Kit.";
            return;
          }
          err.textContent = errText(ex);
        }
      },
    },
    eyebrow("VAULT · THIS DEVICE"),
    h("h1", { class: "disp" }, "Unlock the vault"),
    h("p", { class: "lead" }, known
      ? "Type your password to open the vault."
      : "Type your password and your Secret Key. After this unlock, this device needs only your password."),
    quickBox,
    field("MASTER PASSWORD", pw),
    skField,
    useKey,
    h("label", { class: "check" }, stay, "Stay unlocked for the background service"),
    cta("Unlock", () => {}, { type: "submit" }),
    err,
  );
}

export function unlock(root: HTMLElement, sample?: Kit): void {
  replace(root, simpleBar(null), h("div", { class: "pair" }, unlockForm(), sample ? kitCard(sample) : null));
}

export function init(root: HTMLElement): void {
  const device = h("input", { value: S.app?.computer_name ?? "", placeholder: "device name" });
  const pw = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 8 });
  const again = h("input", { type: "password", autocomplete: "new-password", required: true });
  const err = h("div", { class: "err", role: "alert" });
  const submit = cta("Create vault", () => {}, { type: "submit" });
  replace(
    root,
    simpleBar(null),
    h(
      "div",
      { class: "pair" },
      h(
        "form",
        {
          onsubmit: async (e: Event) => {
            e.preventDefault();
            err.textContent = "";
            if (pw.value !== again.value) return void (err.textContent = "The two passwords differ.");
            if (pw.value.length < 8) return void (err.textContent = "The password needs at least 8 characters.");
            submit.disabled = true;
            try {
              S.kit = await initVault(pw.value, device.value);
              pw.value = again.value = "";
              // Start the background service now, so the user never sees the "does not run" screen after setup.
              // Settings > App turns it off.
              S.service = startService().catch(() => {});
              await S.refresh();
              S.go("kit");
            } catch (ex) {
              err.textContent = errText(ex);
              submit.disabled = false;
            }
          },
        },
        eyebrow("STEP 2 OF 4 · NEW VAULT"),
        h("h1", { class: "disp" }, "Create your vault"),
        h("p", { class: "lead" }, "Choose a master password. Warden makes a Secret Key and shows it one time, in the Emergency Kit."),
        field("DEVICE NAME", device),
        field("MASTER PASSWORD", pw),
        field("REPEAT PASSWORD", again),
        submit,
        err,
      ),
    ),
  );
}

export function kit(root: HTMLElement): void {
  const k = S.kit;
  if (!k) return S.go("tokens");
  replace(
    root,
    simpleBar(null),
    h(
      "div",
      { class: "pair" },
      h(
        "form",
        { onsubmit: (e: Event) => e.preventDefault() },
        eyebrow("STEP 3 OF 4 · VAULT CREATED"),
        h("h1", { class: "disp" }, "Store your Secret Key"),
        h("p", { class: "lead" }, "The vault is ready. Print the Emergency Kit or write the key down. Warden cannot show the key again."),
        h("p", { class: "hint" }, "Without the kit, a lost password means a lost vault."),
        btn("Save as PDF", () => window.print(), "solid"),
        ...kitProof(k, () => {
          S.kit = null;
          S.go("connect");
        }),
      ),
      kitCard(k),
    ),
  );
}

export function down(root: HTMLElement): void {
  const err = h("div", { class: "err", role: "alert" }, S.app?.error ?? "");
  const check = async (): Promise<boolean> => {
    await S.refresh();
    if (S.app?.daemon_up) {
      S.go("tokens");
      return true;
    }
    return false;
  };
  const b = cta("Start the background service", async () => {
    b.disabled = true;
    err.textContent = "";
    try {
      await startService();
      toast("ok", "STARTED", "The background service runs.");
      await check();
    } catch (e) {
      err.textContent = errText(e);
    }
    b.disabled = false;
  });
  const retry = btn("Try again", async () => {
    err.textContent = "";
    if (!(await check().catch(() => false))) err.textContent = "The background service still does not run.";
  });
  const page = h(
    "div",
    { class: "center" },
    eyebrow("BACKGROUND SERVICE · NOT RUNNING"),
    h("h1", { class: "disp" }, "The background service does not run"),
    h("p", { class: "lead" }, "The service holds your vault and rotates your tokens. Warden checks again every 20 seconds."),
    h("div", { class: "acts" }, b, retry),
    err,
    h("details", { class: "hint" }, h("summary", {}, "Advanced"), h("p", { class: "hint" }, "Terminal command: aivory-warden service install")),
  );
  replace(root, simpleBar(null), page);
  // Check again while this screen shows. The timer stops when the screen goes away.
  const timer = setInterval(() => {
    if (!page.isConnected) return clearInterval(timer);
    void check().catch(() => undefined);
  }, 20000);
}
