// Staging-only customer portal. Buyer credentials are never persisted client-side.
const script = String.raw`(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const say = text => { el("status").textContent = text; };
  const actions = visible => { el("actions").hidden = !visible; };
  let session = null;
  let controller = null;
  let epoch = 0;
  function clear() {
    epoch += 1;
    controller?.abort();
    controller = null;
    session = null;
    for (const id of ["case", "token", "reference"]) el(id).value = "";
    el("authorized").checked = false;
    el("report").textContent = "";
    actions(false);
  }
  function stageText(state) {
    const text = {
      approved: "Scope approved. Checkout is not yet linked.",
      checkout_bound: "Awaiting verified sandbox payment.",
      paid: "Sandbox payment verified. You can submit synthetic intake.",
      intake_received: "Synthetic intake received.",
      report_ready: "Synthetic report is available.",
      delivered: "Synthetic report is available."
    };
    return Object.hasOwn(text, state) ? text[state] : "Case status received.";
  }
  async function run(suffix, action, body) {
    if (!session) return;
    controller?.abort();
    controller = new AbortController();
    const current = ++epoch;
    const { id, token } = session;
    say("Checking…");
    try {
      const options = {
        method: body ? "POST" : "GET",
        headers: { Authorization: "Bearer " + token, Accept: "application/json" },
        cache: "no-store", credentials: "omit", redirect: "error",
        referrerPolicy: "no-referrer", signal: controller.signal
      };
      if (body) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(body);
      }
      const response = await fetch("/sprint/buyer/" + encodeURIComponent(id) + suffix, options);
      if (current !== epoch) return;
      if (!response.ok) {
        if ([401, 403].includes(response.status) || (!suffix && response.status === 404)) {
          clear(); say("Could not open this case. Verify the case ID and token.");
        } else if (action === "report" && [404, 409, 423].includes(response.status)) {
          say("No report is available for this case yet.");
        } else if (action === "intake" && response.status === 409) {
          say("Intake is not available in this case's current state. Check status.");
        } else {
          say("The request could not be completed. Verify your inputs or try again later.");
        }
        return;
      }
      const type = response.headers.get("content-type") || "";
      if (!/^application\/json(?:;|$)/i.test(type)) throw Error("Unexpected format");
      const data = await response.json();
      if (current !== epoch) return;
      if (action === "report") {
        if (typeof data?.report !== "string" || !data.report.trim()) throw Error("Unexpected report");
        el("report").textContent = data.report.slice(0, 200000);
        const version = Number.isSafeInteger(data.version) && data.version > 0 ? " (version " + data.version + ")" : "";
        say("Synthetic report displayed below" + version + ".");
      } else if (action === "intake") {
        if (data?.result !== "intake_received") throw Error("Unexpected intake result");
        say("Synthetic intake received.");
      } else {
        actions(true);
        say(stageText(data?.state));
      }
    } catch (e) {
      if (current === epoch && e?.name !== "AbortError") say("The request could not be completed. Try again later.");
    }
  }
  el("open-case").addEventListener("submit", event => {
    event.preventDefault();
    const id = el("case").value.trim();
    const token = el("token").value.trim();
    clear();
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(id) || !/^[A-Za-z0-9._~-]{16,512}$/.test(token)) {
      say("Check the case ID and token."); return;
    }
    session = { id, token };
    return run("", "open");
  });
  el("status-button").addEventListener("click", () => run("", "open"));
  el("report-button").addEventListener("click", () => {
    el("report").textContent = "";
    return run("/report", "report");
  });
  el("intake").addEventListener("submit", event => {
    event.preventDefault();
    const reference = el("reference").value.trim();
    if (!el("authorized").checked || !/^[A-Za-z0-9._-]{1,96}$/.test(reference)) {
      say("Confirm authorization and enter a synthetic reference using only letters, numbers, dots, underscores or hyphens.");
      return;
    }
    el("reference").value = "";
    el("authorized").checked = false;
    return run("/intake", "intake", { authorized: true, synthetic_reference: reference });
  });
  el("lock").addEventListener("click", () => { clear(); say("Portal locked."); });
  addEventListener("pagehide", clear);
})();`;
const page = `
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Agent Security Sprint — synthetic staging portal</title>
</head>
<body>
<main>
<h1>AI Agent Security Sprint</h1>
<p><strong>Staging only.</strong> Use synthetic references and materials only. Do not submit credentials, customer details or production information.</p>
<form id="open-case" method="post" autocomplete="off">
<label>Case ID <input id="case" required maxlength="128" spellcheck="false" autocomplete="off"></label>
<label>Private case token <input type="password" id="token" required maxlength="512" autocomplete="off"></label>
<button type="submit">Open case</button>
</form>
<p id="status" role="status" aria-live="polite">Enter your case ID and private token. Payment status here is not an email confirmation.</p>
<section id="actions" hidden aria-label="Case actions">
<button type="button" id="status-button">Check status</button>
<button type="button" id="report-button">View synthetic report</button>
<button type="button" id="lock">Lock portal</button>
<form id="intake" method="post" autocomplete="off">
<p><label>Synthetic reference <input id="reference" required maxlength="96" spellcheck="false" autocomplete="off"></label></p>
<p><label><input type="checkbox" id="authorized" required>I am authorized to submit this synthetic reference.</label></p>
<button type="submit">Submit synthetic intake</button>
</form>
</section>
<pre id="report" aria-label="Synthetic report"></pre>
</main>
<script>${script}</script>
</body></html>
`;

const headers = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "private, no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()"
};

export async function buyerPortal(request, env) {
  const url = new URL(request.url);
  if (url.pathname !== "/sprint/portal") return null;
  if (request.method !== "GET" || env?.SPRINT_ENV !== "staging" || url.search) {
    return new Response(null, { status: 404, headers });
  }
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(script)));
  const hash64 = btoa(String.fromCharCode(...hash));
  const csp = "default-src 'none'; script-src 'sha256-" + hash64 +
    "'; connect-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'";
  return new Response(page, { headers: { ...headers, "Content-Security-Policy": csp } });
}

