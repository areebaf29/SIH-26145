"use strict";
const el = (id) => document.getElementById(id);
let page = location.pathname;
const pages = {
  "/": [
    "SOC overview",
    "Traffic, detector output and the latest findings from your assigned source.",
  ],
  "/architecture": [
    "Signal path",
    "Collection, detection and forensic integrity for this source.",
  ],
  "/traffic": [
    "Network traffic",
    "Inspect packet volume and directional flow records.",
  ],
  "/alerts": [
    "Threat alerts",
    "Open a finding to see the threshold, time window and supporting evidence.",
  ],
  "/timeline": [
    "Event timeline",
    "Observation and receipt times for the complete source history.",
  ],
  "/integrity": [
    "Evidence integrity",
    "Inspect linked forensic records and verify their source evidence.",
  ],
};
const titles = {
  network_flow: "Network flow",
  endpoint_metrics: "Endpoint sample",
  authentication_failure: "Failed authentication",
};
const stamp = (value) =>
  new Date(value)
    .toISOString()
    .replace("T", " ")
    .replace(/\.\d{3}Z$/, " UTC");
const short = (value) => stamp(value).slice(11, 19);
const fmt = (value) => Number(value).toLocaleString();
const show = (id, visible) => {
  el(id).hidden = !visible;
};
const make = (tag, text) => {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
};
const fail = (message) => {
  el("error").textContent = message;
  show("error", true);
};
async function api(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  if (!response.ok)
    throw new Error("Request failed (" + response.status + ").");
  return response.json();
}
let minutes = [],
  alertCursor = null,
  eventCursor = null,
  lastHeight = null,
  audio = null;
let demo = null,
  demoHosts = {},
  inspection = 0,
  eventRequest = 0,
  alertRequest = 0;
const presentHost = (ip) => (demoHosts[ip] ? demoHosts[ip] + " · " + ip : ip);
const element = el("detail");
function openDetail(title) {
  const body = el("detail-body");
  body.replaceChildren(make("h2", title));
  if (!element.open) element.showModal();
  return body;
}
function fields(body, entries) {
  const list = document.createElement("dl");
  for (const [key, value] of entries)
    list.append(make("dt", key), make("dd", String(value)));
  body.append(list);
}
function entry(container, time, title, info, click) {
  const row = make("button", "");
  row.className = "entry";
  row.append(
    make("span", time),
    make("strong", title),
    make("em", info + " ↗"),
  );
  row.onclick = () =>
    Promise.resolve(click()).catch((error) => fail(error.message));
  container.append(row);
}
const empty = (container, text) => {
  const p = make("p", text);
  p.className = "empty";
  container.append(p);
};
async function eventDetail(id) {
  const token = ++inspection;
  const { payload: p, received_at: r } = await api("/api/events/" + id);
  if (token !== inspection) return;
  const body = openDetail(titles[p.event_type]);
  fields(body, [
    ["Event ID", p.event_id],
    ["Observed", stamp(p.observed_at)],
    ["Received", stamp(r)],
    ["Origin", p.origin],
    ...Object.entries(p.data).map(([k, v]) => [
      k.replaceAll("_", " "),
      k.endsWith("_ip") ? presentHost(v) : v,
    ]),
  ]);
}
async function alertDetail(height) {
  const token = ++inspection;
  const block = await api("/api/alerts/" + height);
  if (token !== inspection) return;
  const r = block.record,
    body = openDetail(r.title);
  body.append(make("p", r.origin === "pcap_replay" ? "Historical capture replay" : "Collected telemetry"));
  body.append(make("p", presentHost(r.subject) + " reached " + fmt(r.value) + " " + r.unit +
    " during this window. The " + r.title + " rule triggers at " + fmt(r.threshold) + "."));
  fields(body, [
    ["Assessment", "Rule threshold crossed · analyst review"],
    ["Priority", r.severity],
    ["Observed host", presentHost(r.subject)],
    [
      "Measurement",
      fmt(r.value) + " " + r.unit + " (threshold " + fmt(r.threshold) + ")",
    ],
    ["Window", stamp(r.window_start) + " – " + short(r.window_end) + " UTC"],
    ["Detected", stamp(r.detected_at)],
    ["Origin", r.origin],
    ["Ledger block", height],
    ["Local link", block.link_valid ? "Verified" : "Verification failed"],
    ["Matching records", r.matching_records],
    ["Evidence verified", block.verified_events + " / " + r.evidence.length],
    ["SHA-256", block.block_hash],
    ["Previous block", block.previous_hash],
  ]);
  body.append(make("h2", "Evidence timeline"));
  let cursor = 0;
  function appendEvidence() {
    for (const ref of r.evidence.slice(cursor, cursor + 50)) {
      const item = block.evidence_details?.[ref.event_id];
      const route = item?.source_ip && item.destination_ip
        ? presentHost(item.source_ip) + " → " + presentHost(item.destination_ip)
          + (item.destination_port == null ? "" : " · port " + item.destination_port)
        : ref.event_id;
      const reference = item?.audit_source
        ? item.audit_source + " · " + item.audit_record
        : item ? "Inspect event" : "Evidence unverified";
      entry(body, short(ref.observed_at), route, reference, () => eventDetail(ref.event_id));
    }
    cursor += 50;
    if (cursor < r.evidence.length) {
      const more = make("button", "More evidence");
      body.append(more);
      more.onclick = () => {
        more.remove();
        appendEvidence();
      };
    }
  }
  appendEvidence();
}
function alertRow(list, b) {
  entry(
    list,
    short(b.record.detected_at) + " UTC",
    b.record.title,
    b.record.severity + " · " + presentHost(b.record.subject),
    () => alertDetail(b.height),
  );
}
async function alerts(append = false) {
  const request = ++alertRequest;
  const rows = await api(
    "/api/alerts" + (append ? "?before=" + alertCursor : ""),
  );
  if (request !== alertRequest) return;
  const list = el(page === "/integrity" ? "blocks" : "alerts-list");
  if (!append) list.replaceChildren();
  for (const row of rows) {
    if (page === "/integrity")
      entry(
        list,
        "Block " + row.height,
        row.record.title,
        row.block_hash.slice(0, 14),
        () => alertDetail(row.height),
      );
    else alertRow(list, row);
  }
  if (!list.children.length)
    empty(list, "No rule thresholds crossed in this source.");
  alertCursor = rows.at(-1)?.height;
  const button = el("older-alerts");
  list.after(button);
  show("older-alerts", rows.length === 50);
}
async function events(append = false) {
  const request = ++eventRequest;
  const params = new URLSearchParams();
  const kind = page === "/traffic" ? "network_flow" : el("kind").value;
  if (kind) params.set("kind", kind);
  if (append && eventCursor) {
    params.set("before", eventCursor.received_at);
    params.set("event_id", eventCursor.cursor_id);
  }
  const rows = await api("/api/timeline?" + params);
  if (request !== eventRequest) return;
  const list = el("events");
  if (!append) list.replaceChildren();
  for (const { payload: p, received_at: r } of rows) {
    if (p.event_type === "detection") {
      entry(list, stamp(r), p.title, "Alert detected", () =>
        alertDetail(p.height),
      );
      continue;
    }
    const path = p.data.source_ip
      ? presentHost(p.data.source_ip) +
        " → " +
        presentHost(p.data.destination_ip)
      : titles[p.event_type];
    entry(list, stamp(r), path, p.origin, () => eventDetail(p.event_id));
  }
  if (!list.children.length) empty(list, "No matching receipts.");
  eventCursor = rows.at(-1);
  show("older-events", rows.length === 50);
}
function draw() {
  const canvas = el("chart"),
    width = canvas.clientWidth,
    h = canvas.clientHeight;
  if (!width || !h) return;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = width * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const visible = minutes.slice(-Number(el("range").value));
  const key = el("measure").value,
    values = visible.map((m) => m[key]);
  const max = Math.max(2, ...values),
    step = Math.ceil(max / 2),
    ceiling = 2 * step;
  const left = 55,
    bottom = h - 12,
    top = 14;
  ctx.font = "11px monospace";
  for (let i = 0; i <= 2; i++) {
    const y = bottom - (i * (bottom - top)) / 2;
    ctx.fillStyle = "#adc0c5";
    ctx.fillText(
      Intl.NumberFormat("en", { notation: "compact" }).format(i * step),
      2,
      y + 3,
    );
    ctx.strokeStyle = "#304047";
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }
  ctx.fillStyle = "#76ead1";
  const bar = (width - left) / Number(el("range").value);
  values.forEach((v, i) => {
    if (v) {
      const size = Math.max(2, (v / ceiling) * (bottom - top));
      ctx.fillRect(left + i * bar, bottom - size, Math.max(1, bar - 1), size);
    }
  });
  el("chart-start").textContent = minutes.length
    ? short(visible[0].minute).slice(0, 5)
    : "";
  el("chart-end").textContent = minutes.length
    ? short(minutes.at(-1).minute).slice(0, 5)
    : "";
  el("chart-summary").textContent = minutes.length
    ? fmt(values.reduce((a, b) => a + b, 0)) +
      " " +
      key +
      " · " +
      el("range").value +
      " minutes"
    : "Data unavailable";
}
function ring() {
  if (!audio || audio.state !== "running") return;
  const osc = audio.createOscillator(),
    gain = audio.createGain(),
    t = audio.currentTime;
  osc.frequency.value = 740;
  gain.gain.setValueAtTime(0.07, t);
  gain.gain.exponentialRampToValueAtTime(0.001, t + 0.4);
  osc.connect(gain).connect(audio.destination);
  osc.start();
  osc.stop(t + 0.4);
}
let snapshotStarted = null;
function updateAge() {
  if (snapshotStarted !== null)
    el("data-age").textContent = Math.floor((performance.now() - snapshotStarted) / 1000) + " s";
}
setInterval(updateAge, 1000);

function renderHealth(d) {
  const health = d.sensor_health;
  const flow = d.telemetry.last_live_flow;
  const recent = flow && Date.parse(d.as_of) - Date.parse(flow) <= 60000;
  const labels = {
    healthy: recent ? "Healthy · receiving traffic" : "Healthy · no live receipts in 1 min",
    stopped: "Sensor stopped",
    overdue: "Sensor heartbeat overdue",
    waiting: "Awaiting first heartbeat",
    unavailable: "Heartbeat unavailable",
    unconfigured: d.demo ? "Capture replay · no live heartbeat" : "Heartbeat not configured",
  };
  el("sensor-state").textContent = labels[health.status];
  el("heartbeat-time").textContent = health.last_heartbeat ? stamp(health.last_heartbeat) : "—";
  el("flow-time").textContent = flow ? stamp(flow) : "—";
}
let browsingHistory = false;
async function refresh(manual = false) {
  const button = el("refresh");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const started = performance.now();
    const d = await api("/api/overview");
    minutes = d.minutes;
    draw();
    demo = d.demo;
    demoHosts = demo?.hosts ?? {};
    show("demo", !!demo);
    if (d.telemetry.status === "unavailable" || d.alerts.status !== "available")
      throw new Error("Monitoring data unavailable.");
    snapshotStarted = started;
    updateAge();
    renderHealth(d);
    el("source").textContent = d.scope.source_id;
    el("event-count").textContent = fmt(d.telemetry.event_count);
    el("alert-count").textContent = fmt(d.alerts.count);
    el("last-received").textContent = d.telemetry.last_received
      ? short(d.telemetry.last_received)
      : "—";
    const newest = d.alerts.recent[0];
    if (newest && lastHeight !== null && newest.height > lastHeight) {
      el("notice").textContent =
        "New alert · " + newest.record.title + " · Inspect finding ↗";
      el("notice").onclick = (e) => {
        e.preventDefault();
        alertDetail(newest.height).catch((err) => fail(err.message));
      };
      show("notice", true);
      ring();
    }
    lastHeight = newest?.height ?? 0;
    if (page === "/" || page === "/alerts") {
      const distribution = el("distribution");
      distribution.replaceChildren();
      for (const [title, count] of Object.entries(d.alerts.categories).sort(
        (a, b) => b[1] - a[1],
      )) {
        const line = make("div", "");
        line.className = "distribution";
        const bar = make("progress", "");
        bar.max = Math.max(1, d.alerts.count);
        bar.value = count;
        line.append(make("span", title), bar, make("strong", String(count)));
        distribution.append(line);
      }
      if (!distribution.children.length)
        empty(distribution, "No classified activity.");
    }
    if (page === "/") {
      const list = el("alerts-list");
      list.replaceChildren();
      d.alerts.recent.forEach((b) => alertRow(list, b));
      if (!newest) empty(list, "No alerts recorded.");
      const intervals = d.shadow.intervals ?? [];
      const names = new Set(intervals.flatMap((i) => Object.keys(i.detectors)));
      el("shadow").replaceChildren();
      for (const name of names) {
        const enabled = intervals.filter((i) => i.detectors[name]);
        el("shadow").append(
          make(
            "p",
            name.replaceAll("_", " ") +
              ": " +
              enabled.reduce((n, i) => n + i.detectors[name].would_flag, 0) +
              " flags / " +
              enabled.reduce((n, i) => n + i.windows, 0) +
              " windows",
          ),
        );
      }
      if (!names.size)
        empty(el("shadow"), "Shadow scoring · " + d.shadow.status);
    } else if (page === "/architecture") {
      const stages = el("stages");
      stages.replaceChildren();
      const stagesData = [
        [
          "Authorized network",
          demo
            ? "Windows Server ↔ Linux guest · capture replay"
            : "Site-configured source",
          "/traffic",
        ],
        [
          "Traffic mirror / data diode",
          "Passive receive path · physical isolation requires site verification",
          "/traffic",
        ],
        [
          "Capture & preprocessing",
          fmt(d.telemetry.event_count) +
            " receipts · aligned five-minute feature windows",
          "/timeline",
        ],
        [
          "Detection engine",
          "Window rules and scoped policies · shadow models " + d.shadow.status,
          "/",
        ],
        [
          "Threat classification",
          Object.keys(d.alerts.categories).length + " observed rule categories",
          "/alerts",
        ],
        [
          "Alerts & forensic records",
          fmt(d.alerts.count) +
            " sealed findings · inspect evidence and hashes",
          "/integrity",
        ],
      ];
      for (const [name, description, url] of stagesData) {
        const li = make("li", ""),
          a = make("a", "");
        a.href = url;
        a.append(make("strong", name), make("p", description));
        li.append(a);
        stages.append(li);
      }
    } else if (manual || !browsingHistory) {
      if (page === "/traffic" || page === "/timeline") await events();
      else await alerts();
    }
    show("export-panel", page === "/integrity" && d.role === "exporter");
    show("upload-panel", page === "/traffic" && d.role === "uploader");
    el("connection").textContent = "Live · 3s";
    el("updated").textContent = "Updated " + stamp(d.as_of);
    show("error", false);
  } catch (error) {
    el("sensor-state").textContent = "Current health unknown";
    el("connection").textContent = "Disconnected";
    fail(error.message);
  } finally {
    button.disabled = false;
  }
}
function route() {
  page = location.pathname;
  browsingHistory = false;
  alertCursor = null;
  eventCursor = null;
  alertRequest++;
  eventRequest++;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.pathname === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = pages[page][0] + " · NexGuard";
  el("title").textContent = pages[page][0];
  el("crumb").textContent = pages[page][0];
  el("subtitle").textContent = pages[page][1];
  show("stats", page === "/" || page === "/alerts");
  show("architecture", page === "/architecture");
  show("overview", page === "/");
  show("models", page === "/");
  show("chart-panel", page === "/" || page === "/traffic");
  show("alerts-panel", page === "/" || page === "/alerts");
  show("all-alerts", page === "/");
  show("timeline-panel", page === "/traffic" || page === "/timeline");
  show("kind", page === "/timeline");
  show("chain", page === "/integrity");

  show("older-alerts", false);
  show("older-events", false);
  show("export-panel", false);
  show("upload-panel", false);
  refresh(true);
}
document.addEventListener("click", (e) => {
  const link = e.target.closest("a[href]");
  if (
    !link ||
    e.defaultPrevented ||
    e.button !== 0 ||
    e.ctrlKey ||
    e.metaKey ||
    e.shiftKey ||
    e.altKey ||
    link.origin !== location.origin ||
    !Object.hasOwn(pages, link.pathname)
  )
    return;
  e.preventDefault();
  history.pushState({}, "", link.pathname);
  route();
  window.scrollTo(0, 0);
});
window.addEventListener("popstate", route);
el("refresh").onclick = () => {
  browsingHistory = false;
  refresh(true);
};
el("close").onclick = () => element.close();
el("kind").onchange = () => {
  browsingHistory = false;
  events().catch((e) => fail(e.message));
};
for (const [id, fn] of [
  ["older-events", events],
  ["older-alerts", alerts],
])
  el(id).onclick = async () => {
    browsingHistory = true;
    el(id).disabled = true;
    try {
      await fn(true);
    } catch (e) {
      fail(e.message);
    } finally {
      el(id).disabled = false;
    }
  };
el("alarm").onclick = async () => {
  try {
    if (!audio) {
      audio = new AudioContext();
      await audio.resume();
      ring();
      el("alarm").textContent = "Mute sound";
    } else {
      await audio.close();
      audio = null;
      el("alarm").textContent = "Enable sound";
    }
    el("alarm").setAttribute("aria-pressed", String(!!audio));
  } catch (e) {
    fail(e.message);
  }
};
el("measure").onchange = el("range").onchange = () => {
  show("selected-minute", false);
  draw();
};
function chartReading(e) {
  const visible = minutes.slice(-Number(el("range").value));
  const canvas = el("chart"),
    i = Math.max(
      0,
      Math.min(
        visible.length - 1,
        Math.floor(
          ((e.offsetX - 55) / (canvas.clientWidth - 55)) * visible.length,
        ),
      ),
    );
  if (!visible[i]) return "";
  return (
    short(visible[i].minute) +
    " UTC · " +
    fmt(visible[i].packets) +
    " packets · " +
    fmt(visible[i].bytes) +
    " IP bytes"
  );
}
el("chart").onpointermove = (e) => (el("chart").title = chartReading(e));
el("chart").onclick = (e) => {
  el("selected-minute").textContent = chartReading(e);
  show("selected-minute", true);
};
new ResizeObserver(draw).observe(el("chart"));
el("upload").onclick = async () => {
  const file = el("capture").files[0];
  if (!file || file.size > 1048576) {
    el("upload-result").textContent = "Choose a PCAP file up to 1 MiB.";
    return;
  }
  el("upload").disabled = true;
  try {
    const job = await api("/api/upload-jobs", {
      method: "POST",
      headers: { "Content-Type": "application/vnd.tcpdump.pcap" },
      body: file,
    });
    el("upload-result").textContent =
      "Processed " +
      job.frames +
      " frames, including " +
      job.ip_frames +
      " IP frames.";
  } catch (e) {
    el("upload-result").textContent = e.message;
  } finally {
    el("upload").disabled = false;
  }
};
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
el("play").onclick = async () => {
  if (!demo) return;
  const button = el("play"),
    log = el("playback");
  button.disabled = true;
  log.replaceChildren();
  show("playback", true);
  try {
    const blocks = await api("/api/alerts");
    const finding = blocks.find(
      (b) =>
        b.record.title === "Restricted service access" &&
        b.record.subject === demo.windows_ip,
    );
    const evidence = finding
      ? await api("/api/alerts/" + finding.height)
      : null;
    const sealed = new Set(evidence?.record.evidence.map((e) => e.event_id));
    let sounded = false;
    for (const id of demo.event_ids) {
      const { payload: p } = await api("/api/events/" + id);
      entry(
        log,
        short(p.observed_at),
        presentHost(p.data.source_ip) +
          " → " +
          presentHost(p.data.destination_ip),
        p.data.byte_count + " IP bytes",
        () => eventDetail(id),
      );
      if (!sounded && sealed.has(id)) {
        sounded = true;
        ring();
        entry(
          log,
          "Replay alarm",
          finding.record.title,
          "Inspect evidence",
          () => alertDetail(finding.height),
        );
      }
      await wait(420);
    }
  } catch (e) {
    fail(e.message);
  } finally {
    button.disabled = false;
  }
};
route();
window.setInterval(() => {
  if (!document.hidden || audio) refresh();
}, 3000);

el("verify-chain").onclick = async () => {
  const button = el("verify-chain");
  button.disabled = true;
  try {
    const r = await api("/api/integrity");
    el("integrity-result").textContent = r.valid
      ? r.height +
        " linked blocks verified · " +
        (r.signed_height
          ? "Signed checkpoint at block " + r.signed_height
          : "Local verification only")
      : r.detail;
  } catch (error) {
    fail(error.message);
  } finally {
    button.disabled = false;
  }
};
