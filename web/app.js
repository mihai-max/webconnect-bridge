"use strict";
const $ = (id) => document.getElementById(id);
const form = $("settings");
// Server values only fill the form while nobody is editing it.
let dirty = false;

const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });

function text(node, value) {
  if (node.textContent !== value) node.textContent = value;
}

function when(at) {
  const d = new Date(at * 1000);
  const today = d.toDateString() === new Date().toDateString();
  return today ? clock.format(d) : `${day.format(d)}, ${clock.format(d)}`;
}

function ago(seconds) {
  if (seconds < 60) return "just now";
  const units = [[86400, "day"], [3600, "hour"], [60, "minute"]];
  const [size, unit] = units.find(([s]) => seconds >= s);
  const n = Math.floor(seconds / size);
  return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}

function bytes(n) {
  if (n < 1000) return `${n} B`;
  return n < 1e6 ? `${(n / 1e3).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`;
}

const tls = (v) => (v === "TLSv1" ? "TLS 1.0" : v.replace("TLSv", "TLS "));

function summary({ printer, link }) {
  if (printer.state === "unset") {
    return ["Add your printer to start", "Enter its IP address below. The bridge connects as soon as you save."];
  }
  if (printer.state === "checking") {
    return [`Checking ${printer.ip}`, "This can take up to two minutes."];
  }
  if (printer.state === "failed") return ["The printer needs attention", printer.message];
  if (link.ok === false) {
    return ["The bridge can’t reach Brother", `The last connection to ${link.host} failed: ${link.error}`];
  }
  if (link.ok) return ["Web Connect is working", printer.message];
  return ["The printer is ready", `${printer.message} Press Web Connect on the printer to test it.`];
}

function hop(node, state, label) {
  node.dataset.state = state;
  text(node.firstElementChild, label);
}

function render(s) {
  const { printer, link, traffic } = s;
  const [headline, detail] = summary(s);
  text($("headline"), headline);
  text($("detail"), detail);

  const checking = printer.state === "checking";
  $("progress").hidden = !checking;
  $("progress-bar").value = s.progress.percent;
  text($("progress-step"), `${s.progress.step}, ${s.progress.percent}%`);

  text($("stop-printer"), printer.ip || "No address");
  text($("stop-brother"), link.host || "Web Connect");
  hop($("hop-printer"), { unset: "idle", checking: "busy", patched: "ok", failed: "bad" }[printer.state],
    { unset: "Not set up", checking: "Checking", patched: "Certificate installed", failed: "Not connected" }[printer.state]);
  if (link.ok === null) hop($("hop-brother"), "idle", "Not used yet");
  else if (link.ok) hop($("hop-brother"), "ok", `${tls(link.upstream_tls)}, ${ago(s.now - link.at)}`);
  else hop($("hop-brother"), "bad", `Failed ${ago(s.now - link.at)}`);

  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  const address = `${local ? "(this computer’s IP address)" : location.hostname}:${s.settings.proxy_port}`;
  text($("proxy"), address);
  text($("stop-bridge"), `Port ${s.settings.proxy_port}`);
  $("proxy-hint").hidden = !local;
  $("signout").hidden = !s.password;
  $("check").disabled = printer.state === "unset" || checking;
  text($("check"), checking ? "Checking printer" : "Check printer now");

  renderRecording(s.recording, s.password);
  renderServices(s);

  if (!dirty) {
    form.printer_ip.value = s.settings.printer_ip;
    form.watch_seconds.value = s.settings.watch_seconds;
  }

  const parts = [
    `${traffic.conns} ${traffic.conns === 1 ? "connection" : "connections"}`,
    `${bytes(traffic.bytes_down)} received`,
    `${bytes(traffic.bytes_up)} sent`,
  ];
  if (traffic.errors) parts.push(`${traffic.errors} failed`);
  if (traffic.blocked) parts.push(`${traffic.blocked} blocked`);
  text($("traffic"), `${parts.join(", ")} since the bridge started`);
  renderEvents(s.events);
}

function renderRecording(rec, password) {
  $("record").checked = rec.on;
  $("record-warning").hidden = password || !(rec.on || rec.connections);
  $("record-actions").hidden = !rec.connections;
  const amount = `${rec.connections} ${rec.connections === 1 ? "connection" : "connections"}, ${bytes(rec.bytes)}`;
  const minutes = Math.ceil(rec.seconds_left / 60);
  let line = rec.connections ? `Stopped. ${amount} recorded.` : "";
  if (rec.on) line = `Recording for ${minutes} more ${minutes === 1 ? "minute" : "minutes"}. ${amount} so far.`;
  if (rec.full) line += " It is full, so newer traffic is missing.";
  text($("record-status"), line);
}

let shown = "";
function renderEvents(events) {
  const key = `${events.length}/${events.at(-1)?.at}`;
  if (key === shown) return;
  shown = key;
  $("events").replaceChildren(...events.slice().reverse().map((e) => {
    const row = document.createElement("tr");
    const time = document.createElement("td");
    const what = document.createElement("td");
    time.textContent = when(e.at);
    // Event text can come from the network: textContent only, never HTML.
    what.textContent = e.text;
    if (e.level === "error") {
      const tag = document.createElement("b");
      tag.textContent = "Problem";
      what.prepend(tag, " ");
    }
    row.append(time, what);
    return row;
  }));
}

function message(value, error = false) {
  text($("form-msg"), value);
  $("form-msg").classList.toggle("error", error);
}

async function post(path, body = {}) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (r.status === 401) location.replace("/login");
  if (!r.ok) throw new Error((await r.json()).error);
}

const problem = (e) => (e instanceof TypeError ? "The bridge did not answer. Check that it is running." : e.message);

async function refresh() {
  let s;
  try {
    // Without a time limit, one request that never finishes would freeze the page.
    const r = await fetch("/status.json", { signal: AbortSignal.timeout(5000) });
    if (r.status === 401) return location.replace("/login");
    if (!r.ok) throw new Error(`status ${r.status}`);
    s = await r.json();
  } catch {
    text($("headline"), "The bridge is not answering");
    text($("detail"), "Check that the container is running. This page keeps trying.");
    hop($("hop-printer"), "idle", "Unknown");
    hop($("hop-brother"), "idle", "Unknown");
    return;
  }
  render(s);
}

form.addEventListener("input", (e) => {
  dirty = true;
  e.target.removeAttribute("aria-invalid");
  message("");
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = form.querySelector("[type=submit]");
  button.disabled = true;
  try {
    await post("/config", { printer_ip: form.printer_ip.value, watch_seconds: form.watch_seconds.value });
    dirty = false;
    message(form.printer_ip.value.trim() ? "Settings saved. Checking the printer." : "Settings saved.");
    await refresh();
  } catch (err) {
    const field = /interval/.test(err.message) ? form.watch_seconds : form.printer_ip;
    if (!(err instanceof TypeError)) {
      field.setAttribute("aria-invalid", "true");
      field.focus();
    }
    message(problem(err), true);
  }
  button.disabled = false;
});

$("check").addEventListener("click", async () => {
  message("");
  try {
    await post("/check");
    await refresh();
  } catch (err) {
    message(problem(err), true);
  }
});

// The Paperless and AI forms work alike: test on the server, then save.
function serviceForm(id, path) {
  const f = $(id);
  const own = { form: f, dirty: false };
  own.say = (value, error = false) => {
    text($(`${id}-msg`), value);
    $(`${id}-msg`).classList.toggle("error", error);
  };
  own.save = async (body, done, busy = "Testing the connection") => {
    const buttons = f.querySelectorAll("button");
    buttons.forEach((b) => { b.disabled = true; });
    own.say(busy);
    try {
      await post(path, body);
      f.querySelector("[type=password]").value = "";
      own.dirty = false;
      own.say(done);
      await refresh();
      return true;
    } catch (err) {
      own.say(problem(err), true);
      return false;
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
  };
  f.addEventListener("input", () => { own.dirty = true; own.say(""); });
  return own;
}

const paperless = serviceForm("paperless", "/paperless");
paperless.form.addEventListener("submit", (e) => {
  e.preventDefault();
  // form.name is the name of the form itself, so ask for the field by id
  const { url, token } = paperless.form;
  const name = $("paperless_name");
  if (!url.value.trim()) {
    paperless.say("Enter the address of Paperless.", true);
    return url.focus();
  }
  paperless.save({ url: url.value, token: token.value, name: name.value },
    token.value ? "Saved. Open Web Connect on the printer again to see the change." : "The connection works.")
    .then((ok) => { if (ok) name.value = ""; });
});
$("paperless-remove").addEventListener("click", () => paperless.save({ url: "" }, "Paperless removed.", ""));

const ai = serviceForm("ai", "/ai");
const CLAUDE_MODEL = "claude-opus-5-6";
function showProvider() {
  const claude = ai.form.provider.value === "anthropic";
  $("ai-address").hidden = claude;
  ai.form.model.placeholder = claude ? CLAUDE_MODEL : "";
}
ai.form.provider.addEventListener("change", () => {
  ai.form.model.value = "";
  ai.form.url.value = "";
  ai.form.key.placeholder = "";
  showProvider();
});
ai.form.addEventListener("submit", (e) => {
  e.preventDefault();
  const { provider, url, model, key } = ai.form;
  ai.save({ provider: provider.value, url: url.value, model: model.value, key: key.value },
    "Connected. The printer now offers “Sort into documents”.");
});
$("ai-remove").addEventListener("click", () => ai.save({ provider: "" }, "Sorting with AI is off.", ""));

let shownPeople = "";
function renderPeople(people) {
  $("people-box").hidden = !people.length;
  const key = JSON.stringify(people);
  if (key === shownPeople) return;
  shownPeople = key;
  $("people").replaceChildren(...people.map(({ id, name }) => {
    const row = document.createElement("li");
    const label = document.createElement("span");
    const remove = document.createElement("button");
    label.textContent = name;
    remove.type = "button";
    remove.className = "quiet";
    remove.textContent = "Remove";
    remove.setAttribute("aria-label", `Remove ${name}`);
    remove.addEventListener("click", async () => {
      remove.disabled = true;
      try {
        await post("/paperless/remove", { id });
        paperless.say(`${name} removed.`);
        await refresh();
      } catch (err) {
        paperless.say(problem(err), true);
        remove.disabled = false;
      }
    });
    row.append(label, remove);
    return row;
  }));
}

function renderServices(s) {
  if (!paperless.dirty) paperless.form.url.value = s.paperless.url;
  renderPeople(s.paperless.people);
  $("paperless-remove").hidden = !s.paperless.ready;

  const on = Boolean(s.ai.provider);
  text($("ai-state"), on ? "on" : "off");
  $("ai-remove").hidden = !on;
  if (ai.dirty) return;
  if (on) ai.form.provider.value = s.ai.provider;
  ai.form.url.value = s.ai.url;
  ai.form.model.value = s.ai.model;
  ai.form.key.placeholder = s.ai.key ? "Saved" : "";
  showProvider();
}

async function recordAction(path, body) {
  try {
    await post(path, body);
    await refresh();
  } catch (err) {
    text($("record-status"), problem(err));
  }
}
$("record").addEventListener("change", (e) => recordAction("/record", { on: e.target.checked }));
$("record-delete").addEventListener("click", () => recordAction("/record/delete"));

$("signout").addEventListener("click", async () => {
  try {
    await post("/logout");
    location.replace("/login");
  } catch (err) {
    message(problem(err), true);
  }
});

(async function poll() {
  try {
    if (!document.hidden) await refresh();
  } finally {
    setTimeout(poll, $("progress").hidden ? 3000 : 1000);
  }
})();
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
