"use strict";

const byId = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat();
const clock = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false, timeZone: "UTC",
});
const dateTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium", timeStyle: "medium", timeZone: "UTC",
});
const friendlyTypes = { network_flow: "Network flow", endpoint_metrics: "Endpoint metrics" };
const friendlyOrigins = { passive_sensor: "Passive sensor", pcap_replay: "Capture replay", endpoint_agent: "Endpoint agent" };
const friendlyDetectors = {
  phase_6_rules: "Phase 6 rules", frozen_baseline: "Frozen baseline", logistic_candidate: "Logistic candidate",
};
let receipts = [];

function drawReceipts() {
  const canvas = byId("receipts");
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  if (!width || !receipts.length) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const maximum = Math.max(1, ...receipts.map((entry) => entry.events));
  const top = 8, bottom = height - 1, step = width / receipts.length;

  ctx.strokeStyle = "#2b384b";
  for (const fraction of [0, 1 / 3, 2 / 3, 1]) {
    const y = bottom - (bottom - top) * fraction;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }
  ctx.fillStyle = "#63e3cd";
  receipts.forEach((entry, index) => {
    const barHeight = entry.events / maximum * (bottom - top);
    if (barHeight) ctx.fillRect(index * step + 2, bottom - Math.max(barHeight, 2), Math.max(step - 4, 1), Math.max(barHeight, 2));
  });
}

function statusMessage(id, message) {
  const element = byId(id);
  element.textContent = message;
  element.hidden = !message;
}

function renderTelemetry(data, asOf) {
  const ready = data.status !== "unavailable";
  byId("event-count").textContent = ready ? fmt.format(data.event_count) : "—";
  byId("last-received").textContent = data.last_received ? clock.format(new Date(data.last_received)) : "—";
  const receipt = data.last_received ? new Date(data.last_received) : null;
  const receivedRecently = receipt && new Date(asOf) - receipt <= 3_600_000;
  byId("receipt-date").textContent = receipt
    ? `${receipt.toISOString().slice(0, 10)} UTC · ${receivedRecently ? "Within last hour" : "Older than one hour"}`
    : ready ? "No receipts for this source" : "Telemetry unavailable";

  receipts = data.hours ?? [];
  const hasActivity = ready && data.event_count > 0;
  byId("activity-chart").hidden = !hasActivity;
  statusMessage("activity-state", hasActivity ? "" : ready ? "No receipts in the displayed period." : "Telemetry is temporarily unavailable.");
  if (hasActivity) {
    const hour = (value) => new Date(value).toISOString().slice(11, 16);
    byId("first-hour").textContent = hour(receipts[0].start);
    byId("last-hour").textContent = hour(receipts.at(-1).start);
    byId("receipts").setAttribute("aria-label", receipts.map((entry) => `${hour(entry.start)} UTC, ${entry.events} receipts`).join("; "));
    drawReceipts();
  }

  const table = byId("events");
  table.replaceChildren();
  for (const event of data.recent_events ?? []) {
    const row = table.insertRow();
    for (const value of [
      friendlyTypes[event.event_type] ?? event.event_type ?? "Unknown",
      friendlyOrigins[event.origin] ?? event.origin,
      dateTime.format(new Date(event.observed_at)),
      dateTime.format(new Date(event.received_at)),
    ]) row.insertCell().textContent = value;
  }
  byId("table-container").hidden = !table.rows.length;
  statusMessage("recent-state", table.rows.length ? "" : ready ? "No telemetry stored for this source." : "Recent telemetry is unavailable.");
}

function renderShadow(shadow, alerts) {
  const available = shadow.status === "available";
  const intervals = shadow.intervals ?? [];
  const total = intervals.reduce((sum, interval) => sum + interval.windows, 0);
  byId("shadow-count").textContent = available ? fmt.format(total) : "—";
  byId("shadow-context").textContent = intervals.length
    ? `${intervals.length} intervals · Latest end ${dateTime.format(new Date(intervals[0].window_end))} UTC`
    : "Up to 12 committed intervals";
  byId("alert-status").textContent = alerts.status === "unconfigured" ? "No alert stream configured" : "—";

  const counts = new Map();
  for (const interval of intervals) {
    for (const [name, detector] of Object.entries(interval.detectors)) {
      const counter = counts.get(name) ?? { flags: 0, windows: 0 };
      counter.flags += detector.would_flag;
      counter.windows += interval.windows;
      counts.set(name, counter);
    }
  }
  const list = byId("detectors");
  list.replaceChildren();
  for (const [name, counter] of counts) {
    const row = document.createElement("li");
    const label = document.createElement("span");
    const value = document.createElement("strong");
    label.textContent = friendlyDetectors[name] ?? name;
    value.textContent = `${fmt.format(counter.flags)} / ${fmt.format(counter.windows)}`;
    row.append(label, value);
    list.append(row);
  }
  list.hidden = !available || total === 0 || counts.size === 0;
  const messages = {
    unconfigured: "No shadow output directory configured.",
    waiting: "Waiting for committed shadow results.",
    scope_mismatch: "The shadow output belongs to a different source.",
    unavailable: "Shadow results are temporarily unavailable.",
  };
  statusMessage("detector-state", list.hidden ? messages[shadow.status] ?? "No windows scored in the displayed intervals." : "");
}

async function refresh() {
  const button = byId("refresh");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const response = await fetch("/api/overview", { cache: "no-store" });
    if (!response.ok) throw new Error("Overview request failed");
    const data = await response.json();
    byId("source").textContent = data.scope.source_id;
    byId("source").title = `Organization ${data.scope.organization_id} · Site ${data.scope.site_id}`;
    byId("export-panel").hidden = data.role !== "exporter";
    byId("upload-panel").hidden = data.role !== "uploader";
    renderTelemetry(data.telemetry, data.as_of);
    renderShadow(data.shadow, data.alerts);
    statusMessage("error", "");
    byId("updated").textContent = `Updated ${clock.format(new Date(data.as_of))} UTC`;
  } catch {
    statusMessage("error", "Could not refresh the overview. Values from the last successful refresh may be stale.");
    byId("updated").textContent = "Refresh failed";
  } finally {
    button.disabled = false;
  }
}

byId("upload").addEventListener("click", async () => {
  const file = byId("capture").files[0];
  const result = byId("upload-result");
  if (!file || file.size > 1024 * 1024) {
    result.textContent = "Choose a PCAP file up to 1 MiB.";
    return;
  }
  byId("upload").disabled = true;
  result.textContent = "Analyzing capture…";
  try {
    const response = await fetch("/api/upload-jobs", {
      method: "POST", headers: { "Content-Type": "application/vnd.tcpdump.pcap" }, body: file,
    });
    const job = await response.json();
    result.textContent = response.ok
      ? `Processed ${job.frames} frames, including ${job.ip_frames} IP frames.`
      : job.detail;
  } catch {
    result.textContent = "Could not complete the upload.";
  } finally {
    byId("upload").disabled = false;
  }
});

byId("refresh").addEventListener("click", refresh);
new ResizeObserver(drawReceipts).observe(byId("receipts"));
refresh();
window.setInterval(refresh, 30_000);
