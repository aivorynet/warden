/** The Microsoft Store rating request, after a rotation that the user started. */
import { h } from "./dom.js";
import { openStoreReview, reviewDue } from "./api.js";
import { btn, errText, toast } from "./view.js";

/** Show the request when the app says that it is due (Store build, once per version). */
export async function offerReview(): Promise<void> {
  if (!(await reviewDue().catch(() => false))) return;
  const dlg = h("dialog", { class: "coffee-dlg", "aria-labelledby": "review-dlg-t" });
  const close = () => {
    dlg.close();
    dlg.remove();
  };
  const rate = btn("Rate in Microsoft Store", async () => {
    close();
    try {
      await openStoreReview();
    } catch (e) {
      toast("bad", "STORE NOT OPENED", errText(e));
    }
  });
  dlg.addEventListener("cancel", close);
  dlg.append(
    h("h2", { id: "review-dlg-t", class: "disp mid" }, "Rate Warden?"),
    h("p", {}, "Your token rotated. A rating in the Microsoft Store helps other people find Warden."),
    h("div", { class: "foot" }, rate, btn("Not now", close)),
  );
  document.body.append(dlg);
  dlg.showModal();
}
