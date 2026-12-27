"use strict";
const $ = (id) => document.getElementById(id);
const ticket = location.hash.slice(1);
history.replaceState(null, "", "/");
let events = [],
  paused = false,
  session,
  rows = [],
  page,
  timer,
  epoch = 0;
function node(tag, text, cls = "") {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
async function get(path) {
  const r = await fetch("/api/" + path, {
    headers: { Authorization: "Bearer " + ticket },
    redirect: "error",
  });
  if (!r.ok) throw Error("Unavailable");
  return r.json();
}
function title(e) {
  const d = e.data;
  return (
    [
      d.http_method,
      d.path,
      d.rpc_method,
      d.tool_name,
      d.resource_uri,
      d.prompt_name,
      d.discovery_document,
      Array.isArray(d.ttp) ? d.ttp.join(",") : "",
      d.document?.id,
      d.file_served?.mode,
      d.file_served?.name,
      d.submitted?.command,
      e.kind === "network.request" ? "" : e.kind,
    ]
      .filter(Boolean)
      .join("  ")
      .slice(0, 200) || e.kind
  );
}
function outcome(e) {
  return (
    [
      e.data.status,
      e.data.rpc_error ? "RPC error" : "",
      e.data.document?.outcome === "missing"
        ? "Document missing"
        : e.data.tool_error
          ? "Tool error"
          : "",
    ]
      .filter(Boolean)
      .join(" ") || "—"
  );
}
function feed() {
  const q = $("filter").value.trim().toLowerCase();
  const found = events.filter(
    (e) => !q || JSON.stringify(e).toLowerCase().includes(q),
  );
  $("feed").replaceChildren(
    ...found.map((e) => {
      const row = node("button", "", "row");
      row.append(
        node("time", e.observed_at.slice(11, 19)),
        node("span", e.session_id),
        node("div", title(e)),
        node("span", outcome(e), e.data.status >= 400 ? "medium" : ""),
      );
      row.onclick = () => openSession(e.session_id);
      return row;
    }),
  );
  if (!found.length) $("feed").textContent = "No matching observations.";
}
function showWorkflows(report) {
  const panel = $("workflows");
  panel.replaceChildren();
  panel.hidden = !report;
  if (!report) return;
  panel.append(
    node("h2", "Similar workflows on other sensors"),
    node("div", report.steps.join(" → ")),
    node("small", report.canary_type + " · " + report.issued_surface + " → " +
      report.reuse_surface + " · events " + report.events.join(", ")),
    node("p", "Scripts can repeat these steps independently. These sessions remain separate."),
  );
  for (const match of report.matches) {
    const button = node("button", match.session_id.slice(0, 8) + " · events " + match.events.join(", "));
    button.onclick = () => openSession(match.session_id);
    panel.append(button);
  }
  if (report.truncated) panel.append(node("small", "Partial comparison"));
}

function showCampaign(report) {
  const panel = $("campaign");
  panel.replaceChildren();
  panel.hidden = !report?.links?.length;
  if (panel.hidden) return;
  panel.append(
    node("h2", "Possible campaign · " + report.sessions.length + " sessions"),
    node("small", "Shared evidence can travel between unrelated clients. Actor identity remains unknown."),
  );
  for (const link of report.links) {
    const row = node("div", "", "line");
    row.append(node("small", new Date(link.repeated_at).toLocaleString()));
    for (const side of ["origin", "echo"]) {
      const id = link[side + "_session"];
      const button = node("button", id.slice(0, 8) + " · #" + link[side]);
      button.disabled = id === report.root;
      button.title = id;
      button.onclick = () => openSession(id);
      if (side === "echo") row.append(node("span", link.category + " →"));
      row.append(button);
    }
    panel.append(row);
  }
  if (report.truncated)
    panel.append(node("small", "Partial view · additional links omitted."));
}
function showLinks(target, links) {
  target.replaceChildren();
  for (const link of links) {
    const row = node("div", "", "line");
    row.append(
      node(
        "strong",
        link.category === "credential"
          ? "Export credential"
          : "Document revision",
      ),
    );
    row.append(
      node(
        "small",
        link.different_address
          ? "Different source addresses"
          : "Same source address",
      ),
    );
    const preview = link.related_preview;
    if (preview)
      row.append(
        node(
          "small",
          preview.source + " → " + preview.target + " · preview #" + preview.event +
            " · matching link, navigation unconfirmed",
        ),
      );
    for (const [label, id, event] of [
      ["Served", link.origin_session, link.origin],
      ["Repeated", link.echo_session, link.echo],
    ]) {
      const button = node("button", label + " #" + event);
      button.disabled = target === $("sessionLinks") && id === session;
      button.onclick = () => openSession(id);
      row.append(button);
    }
    target.append(row);
  }
}
function stamp(value) {
  return new Date(value).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "medium",
  });
}
function recentReports(reports) {
  $("reports").hidden = !reports?.length;
  $("reportList").replaceChildren(
    ...(reports || []).map((report) => {
      const row = node("button", "", "row");
      row.append(
        node("time", stamp(report.latest)),
        node("span", report.address),
        node(
          "div",
          report.requests + " requests · " + report.observations + " events",
        ),
        node(
          "small",
          report.reuse
            ? "Credential reuse"
            : report.history === "similar_client"
              ? "Similar client seen before"
              : report.history === "address_only"
                ? "Address seen before"
                : "Open report",
          report.reuse ? "error" : "",
        ),
      );
      row.onclick = () => openSession(report.session_id);
      return row;
    }),
  );
}
function showCase(item) {
  const panel = $("case"),
    report = item?.investigation;
  panel.replaceChildren();
  panel.hidden = !report;
  if (!report) return;
  const h = report.history;
  const states = {
    first_in_retention:
      "No earlier session at this address in retained history",
    address_only: "Address seen before",
    similar_client: "Similar client seen before",
    insufficient_evidence: "Insufficient history evidence",
  };
  const head = node("div", "", "line");
  const saveReport = node("button", "Save report");
  saveReport.onclick = () => {
    const result = {
      session_id: item.id,
      generated_at: new Date().toISOString(),
      report,
      classification: item.features.classification,
      evidence_links: item.evidence_links,
      campaign: item.campaign,
      similar_workflows: item.similar_workflows,
      behavior: item.document_behavior,
      jev_advisory: item.jev_review,
      ai_attribution: "not_established",
      authorization: "not_established",
    };
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([JSON.stringify(result, null, 2)], { type: "application/json" }),
    );
    link.download = "investigation-" + item.id + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  head.append(
    node(
      "h2",
      "Investigation · " + report.priority.toUpperCase(),
      report.priority === "escalate" ? "error" : "",
    ),
    saveReport,
  );
  panel.append(
    head,
    node("p", report.summary),
    node(
      "span",
      item.source_ip +
        " · " +
        report.requests +
        " requests · " +
        report.observations +
        " events",
    ),
    node("p", stamp(report.first_seen) + " → " + stamp(report.last_seen)),
  );
  const profile = report.interaction_profile;
  if (profile) {
    panel.append(
      node("h2", "Interaction profile"),
      node(
        "p",
        [
          profile.application_requests + " application requests",
          profile.failed_requests + " failures",
          profile.distinct_documents + " documents opened",
          profile.reference_followed + " references followed",
          profile.matched_downloads + " linked downloads",
          profile.search_after_miss_then_open +
            " searches followed by a successful open after a miss",
          profile.transport_changes + " protocol changes",
        ].join(" · "),
      ),
    );
    const attempts = Object.entries(profile.tool_attempts);
    if (attempts.length)
      panel.append(
        node(
          "p",
          "Tool attempts · " +
            attempts.map(([name, count]) => name + " × " + count).join(" · "),
        ),
      );
    if (profile.window_truncated)
      panel.append(
        node("small", "Profile covers the most recent 256 requests."),
      );
  }
  const progress = report.progression;
  if (progress) {
    panel.append(
      node("h2", "Stage " + progress.highest + " · " + progress.label),
    );
    const steps = node("ol", "", "milestones stages");
    for (const step of progress.evidence) {
      const row = node("li", "");
      row.append(
        node("time", "+" + (step.elapsed_ms / 1000).toFixed(3) + " s"),
        node("div", step.stage + " · " + step.label),
        eventButton(step.event_id),
      );
      steps.append(row);
    }
    panel.append(
      steps,
      node(
        "small",
        "Only observed stages are shown. A response does not prove a file was saved.",
      ),
    );
  }
  const client = report.reported_client || {};
  if (client["user-agent"])
    panel.append(
      node(
        "p",
        "Reported client · " +
          client["user-agent"] +
          " · " +
          (client["accept-language"] || "Language unavailable"),
        "reported",
      ),
    );
  panel.append(
    node("h2", states[h.status]),
    node(
      "small",
      "Same sensor and address. A similar client also matches User-Agent and language. Shared addresses and copied headers can produce matches. Device identity remains unknown.",
    ),
  );
  if (h.previous_matching_request) {
    const earlier = h.previous_matching_request;
    const line = node("div", "", "line");
    line.append(
      node(
        "p",
        "Previous matching request in this session · " +
          stamp(earlier.observed),
      ),
      eventButton(earlier.event_id),
    );
    panel.append(line);
  }
  if (h.previous_sessions) {
    panel.append(
      node(
        "p",
        h.previous_sessions +
          " earlier sessions · " +
          h.profile_matches +
          " profile matches · earliest address sighting " +
          stamp(h.earliest),
      ),
    );
    for (const visit of h.previous) {
      const link = node(
        "button",
        stamp(visit.last_seen) +
          " · " +
          (visit.matched ? "Similar client" : "Address only") +
          " · " +
          visit.requests +
          " requests",
        "visit",
      );
      link.onclick = () => openSession(visit.session_id);
      panel.append(link);
    }
    if (h.previous_sessions > h.previous.length)
      panel.append(
        node("small", "Showing the eight most recent earlier sessions."),
      );
  }
  panel.append(node("h2", "Investigation timeline"));
  const list = node("ol", "", "milestones");
  for (const entry of report.timeline) {
    const row = node("li", "");
    row.append(
      node("time", stamp(entry.observed)),
      node("div", entry.action),
      eventButton(entry.event_id),
    );
    list.append(row);
  }
  panel.append(list);
  if (report.timeline_omitted)
    panel.append(
      node("small", report.timeline_omitted + " other events in full replay. "),
    );
  if (list.querySelector("button:disabled"))
    panel.append(
      node("small", "Load more events below to enable remaining links."),
    );
}

function draw(summary) {
  recentReports(summary.investigations);
  const sensors = summary.delivery?.sensors || [];
  $("delivery").replaceChildren(
    ...sensors.map((s) =>
      node(
        "div",
        s.sensor_id +
          " · " +
          s.status.toUpperCase() +
          " · reported " +
          s.age_seconds +
          "s ago · " +
          s.pending +
          " queued · " +
          s.quarantined +
          " quarantined · " +
          s.overflow +
          " overflows since spool creation",
        s.status !== "current" || s.quarantined || s.overflow ? "error" : "",
      ),
    ),
  );
  if (!sensors.length)
    $("delivery").append(
      node("div", "Sensor delivery unknown · no retained report", "error"),
    );
  $("matches").hidden = !summary.recent_links?.length;
  showLinks($("recentLinks"), summary.recent_links || []);
  const rules = summary.rules;
  const alerts = rules.reduce((n, r) => n + r.alerts, 0);
  $("counts").replaceChildren(
    ...Object.entries({
      Events: summary.events,
      Sessions: summary.sessions,
      Sources: summary.sources,
      Alerts: alerts,
    }).map(([name, value]) => {
      const card = node("article", "");
      card.append(node("small", name), node("b", value));
      return card;
    }),
  );
  $("rules").replaceChildren(
    ...rules.map((r) => {
      const row = node("div", "", "row");
      row.append(
        node("span", r.severity, r.severity),
        node("div", r.rule),
        node("span", r.alerts),
      );
      return row;
    }),
  );
  if (!rules.length) $("rules").textContent = "No alerts in this window.";
  const start = Date.parse(summary.since),
    interval = (Number($("range").value) * 60000) / 40;
  const bins = Array(40).fill(0);
  for (const e of events)
    bins[
      Math.max(
        0,
        Math.min(
          39,
          Math.floor((Date.parse(e.observed_at) - start) / interval),
        ),
      )
    ]++;
  const ctx = $("trend").getContext("2d");
  ctx.clearRect(0, 0, 1000, 155);
  const peak = Math.max(...bins);
  bins.forEach((v, i) => {
    ctx.fillStyle = v ? "#66e5c1" : "#364757";
    const height = v ? (150 * v) / peak : 2;
    ctx.fillRect(i * 25, 155 - height, 19, height);
  });
  $("sample").textContent =
    "Chart and feed · " +
    events.length +
    " latest events in window · peak " +
    peak +
    " per " +
    interval / 1000 +
    "s";
  $("trend").setAttribute(
    "aria-label",
    "Events from oldest to newest: " + bins.join(", "),
  );
  feed();
}
let liveId = 0;
async function refresh() {
  if (paused) return;
  const seq = ++liveId;
  try {
    const result = await get("live?minutes=" + $("range").value);
    if (seq !== liveId || paused) return;
    events = result.items.reverse();
    draw(result.summary);
    const forwarding = $("forwarding");
    forwarding.replaceChildren();
    forwarding.hidden = !Object.keys(result.forwarding || {}).length;
    for (const [stream, value] of Object.entries(result.forwarding || {})) {
      const parts = [
        stream.includes(" · ") ? stream : "XSIAM " + stream,
        value.state,
      ];
      if (value.cursor != null) parts.push("cursor #" + value.cursor);
      if (value.detected_at) {
        if (value.state === "retention gap" && value.last_deleted != null)
          parts.push("highest deleted ID #" + value.last_deleted);
        parts.push("stopped " + new Date(value.detected_at).toLocaleString());
      }
      if (value.id_gap) parts.push("event ID gap " + value.id_gap);
      if (value.last_ack)
        parts.push(
          (value.transport === "syslog+tls"
            ? "last TLS write "
            : "last HTTP acknowledgement ") +
            new Date(value.last_ack * 1000).toLocaleString() +
            " (" +
            value.http_ms +
            " ms)",
        );
      forwarding.append(
        node(
          "div",
          parts.join(" · "),
          value.state === "polling" && !value.id_gap ? "" : "error",
        ),
      );
    }
    $("labState").hidden = !result.lab || result.lab.state === "off";
    $("labState").textContent =
      "Extreme Lab · passive observer " +
      (result.lab?.state || "off") +
      " · response simulation only";
    $("state").className = "";
    $("state").textContent =
      "● OWNER MCP · " + new Date().toISOString().slice(11, 19) + " UTC";
  } catch {
    if (seq !== liveId) return;
    $("state").className = "error";
    $("state").textContent = "Offline · data may be stale · relaunch dashboard";
  }
}
$("pause").onclick = () => {
  liveId++;
  $("next").hidden = true;
  paused = !paused;
  $("pause").textContent = paused ? "Resume" : "Pause";
  $("state").textContent = "Paused";
  refresh();
};
$("range").onchange = () => {
  if (paused) $("pause").click();
  else refresh();
};
$("filter").oninput = feed;
let cursor = 0;
async function historyPage(after) {
  if (!paused) $("pause").click();
  const seq = ++liveId;
  try {
    const result = await get("history?after=" + after);
    if (seq !== liveId) return;
    events = result.items;
    cursor = result.next_after_id;
    $("next").hidden = !result.has_more;
    $("state").textContent = "History · live counts and chart paused";
    feed();
  } catch {
    if (seq === liveId) $("state").textContent = "History unavailable";
  }
}
$("history").onclick = () => historyPage(0);
$("next").onclick = () => historyPage(cursor);
function stop() {
  clearInterval(timer);
  timer = null;
  $("play").textContent = "Play";
}
$("close").onclick = () => $("detail").close();
$("detail").onclose = () => {
  // A queued close event can arrive after the next session has opened.
  if ($("detail").open) return;
  epoch++;
  stop();
};
function eventButton(id, label = "") {
  const button = node("button", label + "#" + id);
  const index = rows.findIndex((e) => e.id === id);
  button.disabled = index < 0;
  button.onclick = () => {
    stop();
    const detail = $("timeline").children[index];
    detail.open = true;
    detail.scrollIntoView({ block: "start" });
  };
  return button;
}
function showBehavior(report) {
  const panel = $("behavior");
  const files = report?.attachments;
  panel.hidden = !report?.outcomes && !files?.recent?.length;
  panel.replaceChildren();
  if (panel.hidden) return;
  const labels = {
    same_target_miss: "Same missing document requested again",
    consecutive_misses: "Consecutive missing documents",
    miss_search_open: "Missing document → search → matching result served",
    result_open: "Listed result served",
    reference_open: "Referenced document served",
  };
  if (files?.recent?.length) {
    const totals = files.counts;
    const modes = {
      rest_preview: "REST preview",
      mcp_preview: "MCP preview",
      download: "File response",
    };
    panel.append(
      node("h2", "Attachments"),
      node(
        "p",
        (totals.rest_preview || 0) +
          (totals.mcp_preview || 0) +
          " previews · " +
          (totals.download || 0) +
          " file responses · " +
          (totals.matched_downloads || 0) +
          " matched to earlier links",
      ),
    );
    for (const file of files.recent) {
      const row = node("div", "", "line");
      row.append(node("small", file.name));
      if (file.listing) row.append(eventButton(file.listing, "Listed "));
      if (file.preview) row.append(eventButton(file.preview, "Preview "));
      row.append(eventButton(file.event, modes[file.mode] + " "));
      panel.append(row);
    }
    panel.append(
      node(
        "small",
        (files.more ? "Latest eight file events. " : "") +
          "Matches use filename and revision. A response cannot confirm the visitor saved the file.",
      ),
    );
  }
  if (report.outcomes) {
    panel.append(
      node("h2", "Document activity"),
      node(
        "p",
        report.distinct_documents +
          (report.distinct_documents === 1
            ? " distinct document served · "
            : " distinct documents served · ") +
          (report.counts.misses || 0) +
          (report.counts.misses === 1 ? " miss" : " misses"),
      ),
    );
  }
  for (const sequence of report.sequences) {
    const row = node("div", "", "line");
    row.append(node("small", labels[sequence.kind] || sequence.kind));
    for (const id of sequence.events) {
      row.append(eventButton(id));
    }
    panel.append(row);
  }
  panel.append(
    node(
      "small",
      [
        "Sequences show request order. Scripts can produce the same pattern.",
        report.window_truncated ? "Latest 256 requests only." : "",
        report.more_sequences ? "Latest eight sequences shown." : "",
        panel.querySelector("button:disabled")
          ? "Load more events to enable missing links."
          : "",
      ]
        .filter(Boolean)
        .join(" "),
    ),
  );
}
let sightings = [];
function clientHints(data) {
  const headers = data.headers || {};
  const ua = String(headers["user-agent"] || "");
  const platform = [
    ["iPhone", /iPhone/],
    ["iPad", /iPad/],
    ["Android", /Android/],
    ["Windows", /Windows NT/],
    ["macOS", /Macintosh/],
    ["Linux", /Linux/],
  ].find(([, pattern]) => pattern.test(ua));
  const browser = [
    ["Edge", /Edg(iOS|A)?\//],
    ["Chrome", /(CriOS|Chrome)\//],
    ["Firefox", /(FxiOS|Firefox)\//],
    ["Safari", /Version\/.*Safari\//],
  ].find(([, pattern]) => pattern.test(ua));
  return [
    platform?.[0],
    browser?.[0],
    headers["accept-language"]?.split?.(",")[0],
  ]
    .filter(Boolean)
    .join(" · ");
}
function showIncident(report) {
  const box = $("incident");
  box.replaceChildren();
  box.hidden = !report;
  if (!report) return;
  box.append(
    node("h2", "Device investigation · " + report.alias),
    node("p", report.summary),
    node(
      "small",
      "Local network match within ±15 minutes of the latest matched request on this page. Shared or changing addresses can mislead. Identity unverified.",
    ),
  );
  if (report.partial)
    box.append(
      node(
        "p",
        "Partial evidence · session or page limit reached, or related records unavailable.",
      ),
    );
  if (report.exercise)
    box.append(
      node(
        "p",
        "Portable exercise pattern · the tag and sequence can be imitated. AI use is unconfirmed.",
      ),
    );
  box.append(node("h3", "Combined timeline"));
  for (const e of report.timeline)
    box.append(
      node(
        "div",
        new Date(e.time).toLocaleTimeString() +
          " · #" +
          e.id +
          " · " +
          e.action +
          " · " +
          e.session.slice(0, 8),
      ),
    );
  box.append(node("h3", "Jev · advisory only"));
  for (const r of report.reviews)
    box.append(
      node(
        "div",
        r.session.slice(0, 8) +
          " · " +
          (r.status === "complete"
            ? [r.model, r.actor_hypothesis, "through #" + r.through_event]
                .filter(Boolean)
                .join(" · ")
            : (r.status || "unavailable").replaceAll("_", " ")),
      ),
    );
  box.append(node("h3", "Recent sessions · last 24 hours, up to 10"));
  for (const [sid, at] of report.history) {
    const b = node(
      "button",
      new Date(at * 1000).toLocaleString() + " · " + sid.slice(0, 8),
    );
    b.disabled = sid === session;
    b.onclick = () => openSession(sid);
    box.append(b);
  }
  const actions = node("div", "", "line");
  for (const [label, name, data] of [
    [
      "Save investigation",
      "incident",
      {
        timeline: report.timeline,
        reviews: report.reviews,
        summary: report.summary,
        partial: report.partial,
        exercise: report.exercise,
      },
    ],
    ["Save XSIAM issue JSON", "xsiam", report.issue],
  ]) {
    if (!data) continue;
    const b = node("button", label);
    b.onclick = () => {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
      );
      link.download = name + "-" + session + ".json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    };
    actions.append(b);
  }
  box.append(actions);
}

function showLab(state) {
  const panel = $("lab");
  panel.replaceChildren();
  panel.hidden = state !== "active" && !sightings.length;
  if (panel.hidden) return;
  const levels = [
    "Observe",
    "Inspect activity",
    "Review revision",
    "Review credential issuance",
    "Simulate holding later requests",
    "Simulate decoy isolation",
  ];
  const triggers = {
    "canary.reused": 5,
    "canary.issued": 3,
    "canary.followed": 2,
    "request.rejected": 1,
  };
  let level = 0,
    held = 0,
    trigger = null;
  const steps = [];
  for (const event of rows) {
    let next = Object.hasOwn(triggers, event.kind) ? triggers[event.kind] : 0;
    if (event.kind === "network.request") {
      if (level >= 4 && (!trigger || event.request_id !== trigger)) held++;
      if (event.data.command_field) next = 4;
      else if (event.data.file_served || event.data.rpc_method === "tools/call")
        next = 1;
    }
    if (next > level) {
      if (level < 4 && next >= 4) trigger = event.request_id;
      level = next;
      steps.push([level, event.id]);
    }
  }
  panel.append(
    node("h2", "Extreme Lab · simulation only"),
    node("p", "Level " + level + " · " + levels[level]),
  );
  for (const [score, id] of steps)
    panel.append(eventButton(id, "L" + score + " · "));
  panel.append(
    node(
      "p",
      held +
        (held === 1 ? " later request" : " later requests") +
        " would be held in this replay. No traffic blocked. " +
        (page.has_more ? "Only loaded events evaluated." : ""),
    ),
  );
  const devices = new Map();
  for (const observation of sightings) {
    if (observation.alias) devices.set(observation.alias, observation);
  }
  panel.append(node("h2", "Local network evidence"));
  const traffic = rows.filter((r) => r.kind === "network.request");
  const hints = [
    ...new Set(traffic.map((r) => clientHints(r.data)).filter(Boolean)),
  ];
  if (hints.length)
    panel.append(node("p", "Self-reported · " + hints.slice(0, 4).join(" / ")));
  const ports = new Set(traffic.map((r) => r.source_port).filter(Boolean));
  if (ports.size)
    panel.append(
      node(
        "small",
        "Observed source ports · " + [...ports].slice(-8).join(", "),
      ),
    );
  if (!devices.size)
    panel.append(
      node(
        "p",
        sightings.length
          ? "No current, unique neighbor mapping. No device match."
          : "No network observation for these requests.",
      ),
    );
  for (const device of devices.values()) {
    panel.append(
      node(
        "p",
        "Network alias " +
          device.alias +
          " · " +
          (device.locally_administered
            ? "locally administered address"
            : "universal address bit") +
          " · " +
          (device.earlier.length
            ? "seen earlier"
            : "no earlier session in memory"),
      ),
    );
    panel.append(eventButton(device.id, "Observed "));
    for (const prior of device.earlier) {
      const button = node(
        "button",
        "Earlier session · " + stamp(prior.time),
        "visit",
      );
      button.onclick = () => openSession(prior.session);
      panel.append(button);
    }
  }
  panel.append(
    node(
      "small",
      "Only the last 24 hours of lab observations are compared. Private addresses may rotate, and gateways may represent multiple clients. A network alias cannot identify a person.",
    ),
  );
}

let accountMatches = [];
function showAccounts() {
  const panel = $("accounts");
  panel.hidden = !accountMatches.length;
  panel.replaceChildren();
  if (panel.hidden) return;
  panel.append(
    node("h2", "Local socket owners"),
    node(
      "small",
      "Linux account at request time. A shared account, browser or proxy can act for someone else. Human identity remains unknown.",
    ),
  );
  const groups = new Map();
  for (const match of accountMatches) {
    if (!groups.has(match.uid)) groups.set(match.uid, []);
    groups.get(match.uid).push(match);
  }
  for (const [uid, matches] of groups) {
    panel.append(
      node(
        "p",
        (matches[0].account || "Local account") +
          " · UID " +
          uid +
          " · " +
          matches.length +
          " matched requests",
      ),
    );
    for (const m of matches.slice(-8)) panel.append(eventButton(m.event));
  }
  panel.append(
    node(
      "small",
      "Latest eight matches per account among loaded events. Unmatched requests remain unassigned.",
    ),
  );
}
function openSession(id) {
  showIncident(null);
  accountMatches = [];
  sightings = [];
  $("lab").hidden = true;
  showAccounts();
  stop();
  epoch++;
  $("campaign").hidden = true;
  $("workflows").hidden = true;
  $("sessionLinks").replaceChildren();
  rows = [];
  page = null;
  session = id;
  if (!$("detail").open) $("detail").showModal();
  $("detail").scrollTop = 0;
  $("label").textContent = "Loading…";
  $("signals").textContent = "";
  $("client").textContent = "";
  showBehavior(null);
  showCase(null);
  $("review").textContent = "";
  $("timeline").replaceChildren();
  $("scope").textContent = "";
  loadPage();
}
async function loadPage() {
  stop();
  const seq = epoch;
  for (const id of ["more", "play", "json", "csv"]) $(id).disabled = true;
  try {
    const res = await get(
      "session/" + session + "?after=" + (page?.next_after_id || 0),
    );
    if (seq !== epoch) return;
    page = res.page;
    rows.push(...page.items);
    rows.sort(
      (a, b) =>
        Date.parse(a.observed_at) - Date.parse(b.observed_at) || a.id - b.id,
    );
    accountMatches.push(...(res.local_accounts || []));
    showAccounts();
    sightings.push(...(res.lab?.events || []));
    showLab(res.lab?.state);
    showIncident(res.incident);
    showCase(res.session);
    showBehavior(res.session.document_behavior);
    showCampaign(res.session.campaign);
    showWorkflows(res.session.similar_workflows);
    const linked = res.session.evidence_links;
    showLinks($("sessionLinks"), linked?.items || []);
    if (linked?.has_more)
      $("sessionLinks").append(node("small", "Showing the 20 latest matches."));
    const c = res.session.features.classification || {};
    $("label").textContent =
      session +
      " · " +
      (c.actor_type === "llm_agent"
        ? "Agent-like workflow · actor uncertain"
        : c.label || "unclear") +
      (c.actor_type === "unclear"
        ? " · insufficient evidence"
        : " · heuristic score " + (c.confidence ?? "unknown"));
    $("signals").textContent =
      "Observed signals · " +
      (c.signals || []).join(", ") +
      (c.actor_type === "llm_agent"
        ? ". A script can reproduce this workflow."
        : (c.signals || []).includes("mcp_pacing_only")
          ? ". Scripted delays can reproduce this pattern."
          : "");
    const ttp = res.session.ttp || c.features?.ttp || {};
    const discovery = res.session.discovery || c.features?.discovery || {};
    const ttpFlags = Array.isArray(ttp.flags) ? ttp.flags : [];
    const documents = Array.isArray(discovery.documents) ? discovery.documents : [];
    $("ttp").textContent = [
      ttpFlags.length ? "TTP flags · " + ttpFlags.join(", ") : "",
      documents.length ? "Discovery documents · " + documents.join(", ") : "",
    ]
      .filter(Boolean)
      .join(" · ");
    const client = c.mcp_client;
    $("client").textContent = client?.name
      ? "Self-reported client · " + client.name + " " + client.version
      : "No client name reported";
    const bases = new Set(rows.map((e) => e.data.conversation_basis));
    const basis = bases.has("ambiguous_connection")
      ? "Multiple possible connections · origin unresolved"
      : bases.has("possible_continuation")
        ? "Possible continuation across connections"
        : bases.has("distinct_discovery")
          ? "Separate discovery on a different connection"
          : bases.has("first_discovery") || bases.has("discovery_connection")
            ? "Discovery on a direct connection"
            : "";
    if (basis) $("client").textContent += " · " + basis;
    const review = res.session.jev_review || {};
    const messages = {
      disabled: "Disabled · deterministic rules only",
      missing_key: "No key configured · deterministic rules only",
      not_reviewed:
        "No review yet · requires 30 minutes idle, sufficient recent events and available budget",
      failed: "Review failed · deterministic rules retained",
    };
    $("review").textContent =
      review.status === "complete"
        ? [
            review.model,
            review.actor_hypothesis
              ? "Actor hypothesis: " +
                review.actor_hypothesis.replaceAll("_", " ")
              : "",
            review.actor_hypothesis && review.actor_hypothesis !== c.actor_type
              ? "Differs from stored session label · evidence windows may differ"
              : "",
            "Through event " + review.through_event,
            "Intent: " + (review.intent || "unclear"),
            "Suggested review: " + (review.review_suggestion || "unavailable"),
            typeof review.response_following_probability === "number"
              ? "Estimated response reuse: " +
                Math.round(100 * review.response_following_probability) +
                "%"
              : "",
          ]
            .filter(Boolean)
            .join(" · ")
        : messages[review.status] || "Review unavailable";
    $("scope").textContent =
      "Replay and export cover " +
      rows.length +
      " loaded events" +
      (page.has_more ? " · more available" : "") +
      " · status and RPC errors only";
    $("timeline").replaceChildren(
      ...rows.map((e) => {
        const d = node("details", "");
        d.append(
          node(
            "summary",
            e.observed_at.slice(0, 19) + "Z  " + title(e) + " → " + outcome(e),
          ),
          node("pre", JSON.stringify(e, null, 2)),
        );
        return d;
      }),
    );
    $("more").disabled = !page.has_more;
    for (const id of ["play", "json", "csv"]) $(id).disabled = !rows.length;
  } catch {
    if (seq === epoch)
      $("scope").textContent =
        "Session unavailable. Close and reopen to retry.";
  }
}
$("more").onclick = loadPage;
$("play").onclick = () => {
  if (timer) return stop();
  let index = 0;
  const items = [...$("timeline").children];
  items.forEach((el) => (el.open = false));
  $("play").textContent = "Stop";
  function next() {
    if (index) items[index - 1].open = false;
    const el = items[index++];
    el.open = true;
    el.scrollIntoView({ block: "nearest" });
    if (index === items.length) stop();
  }
  timer = setInterval(next, 1500);
  next();
};
function save(format) {
  const fields = [
    "id",
    "observed_at",
    "session_id",
    "kind",
    "source_ip",
    "data",
  ];
  const cell = (value) =>
    '"' + JSON.stringify(value ?? null).replaceAll('"', '""') + '"';
  const body =
    format === "json"
      ? JSON.stringify(rows, null, 2)
      : [
          fields.join(","),
          ...rows.map((e) => fields.map((k) => cell(e[k])).join(",")),
        ].join("\r\n");
  const link = node("a", "");
  link.href = URL.createObjectURL(
    new Blob([body], {
      type: format === "json" ? "application/json" : "text/csv",
    }),
  );
  link.download = "session-" + session + "." + format;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}
$("json").onclick = () => save("json");
$("csv").onclick = () => save("csv");
refresh();
setInterval(refresh, 5000);
