/* Draws precomputed keystile results. No validation logic lives here. */
"use strict";

const ANY = "2.5.29.32.0";
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const $ = (id) => document.getElementById(id);
const state = { data: null, example: 0, cert: 0, boxes: [] };

function shortPolicy(oid) {
  if (oid === ANY) return "anyPolicy";
  const corpus = oid.match(/^1\.3\.6\.1\.4\.1\.55555\.1\.(\d+)$/);
  if (corpus) return "P" + corpus[1];
  return "…" + oid.split(".").slice(-2).join(".");
}

function commonName(dn) {
  const found = dn.match(/CN=((?:\\.|[^,])+)/);
  return found ? found[1] : dn;
}

function fit(ctx, text, width) {
  if (ctx.measureText(text).width <= width) return text;
  let cut = text.length;
  while (cut > 1 && ctx.measureText(text.slice(0, cut) + "…").width > width) cut -= 1;
  return text.slice(0, cut) + "…";
}

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

/* Leaves get consecutive slots; a parent sits over the middle of its children. */
function layoutTree(tree) {
  const nodes = [];
  let slot = 0;
  (function place(node, parent) {
    const item = { node, parent, x: 0 };
    nodes.push(item);
    if (!node.children.length) {
      item.x = slot;
      slot += 1;
    } else {
      const kids = node.children.map((kid) => place(kid, item));
      item.x = (kids[0].x + kids[kids.length - 1].x) / 2;
    }
    return item;
  })(tree, null);
  return { nodes, slots: Math.max(slot, 1) };
}

function draw() {
  const example = state.data.examples[state.example];
  const canvas = $("view");
  const width = canvas.parentElement.clientWidth;
  const narrow = width < 560;
  const rows = example.path.length;
  const rowH = narrow ? 96 : 104;
  const top = 34;
  const height = top + rows * rowH + 10;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  canvas.style.height = height + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const font = css("--font");
  const ink = css("--ink"), soft = css("--soft"), line = css("--line");
  const pad = narrow ? 10 : 18;
  const certW = Math.round(narrow ? width * 0.47 : Math.min(330, width * 0.36));
  const treeX = pad + certW + (narrow ? 12 : 40);
  const treeW = width - treeX - pad;

  ctx.textBaseline = "middle";
  ctx.fillStyle = soft;
  ctx.font = `600 12px ${font}`;
  ctx.fillText(fit(ctx, "CERTIFICATION PATH", certW), pad, 16);
  ctx.fillText(fit(ctx, "POLICY TREE", treeW), treeX, 16);

  state.boxes = [];
  const boxH = rowH - 26;
  example.path.forEach((cert, i) => {
    const y = top + i * rowH;
    const colour = css(i === 0 ? "--anchor" : i === rows - 1 ? "--leaf" : "--ca");
    if (i > 0) {  // arrow from the issuer above
      const x = pad + 22;
      ctx.strokeStyle = soft;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(x, y - 26);
      ctx.lineTo(x, y - 3);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 4, y - 9);
      ctx.lineTo(x, y - 2);
      ctx.lineTo(x + 4, y - 9);
      ctx.stroke();
      ctx.fillStyle = soft;
      ctx.font = `11px ${font}`;
      ctx.fillText(fit(ctx, "signs (" + cert.signature + ")", certW - 36), x + 9, y - 13);
    }
    roundRect(ctx, pad, y, certW, boxH, 8);
    ctx.fillStyle = i === state.cert ? "#fff" : css("--card");
    ctx.fill();
    ctx.lineWidth = i === state.cert ? 3 : 1.5;
    ctx.strokeStyle = colour;
    ctx.stroke();
    ctx.fillStyle = colour;
    ctx.fillRect(pad, y + 8, 4, boxH - 16);
    ctx.font = `600 ${narrow ? 13 : 15}px ${font}`;
    ctx.fillStyle = ink;
    ctx.fillText(fit(ctx, commonName(cert.subject), certW - 24), pad + 14, y + 17);
    ctx.font = `12px ${font}`;
    ctx.fillStyle = colour;
    ctx.fillText(fit(ctx, cert.role + " · " + cert.key, certW - 24), pad + 14, y + 37);
    ctx.fillStyle = soft;
    const extras = [];
    if (cert.ca) extras.push(cert.path_len === null ? "CA" : "CA, pathLen " + cert.path_len);
    const names = cert.extensions.map((e) => e.name);
    if (names.includes("nameConstraints")) extras.push("name constraints");
    if (names.includes("policyMappings")) extras.push("mappings");
    if (names.includes("certificatePolicies")) extras.push("policies");
    if (names.includes("subjectAltName")) extras.push("SAN");
    ctx.fillText(fit(ctx, extras.join(" · ") || "no constraints", certW - 24), pad + 14, y + 56);
    state.boxes.push({ x: pad, y, w: certW, h: boxH, index: i });

    ctx.strokeStyle = line;  // row guide through the tree column
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 5]);
    ctx.beginPath();
    ctx.moveTo(treeX, y + boxH / 2);
    ctx.lineTo(width - pad, y + boxH / 2);
    ctx.stroke();
    ctx.setLineDash([]);
  });

  const tree = example.policy_tree;
  if (!tree) {
    ctx.fillStyle = soft;
    ctx.font = `14px ${font}`;
    const y = top + boxH / 2 - 22;
    ctx.fillText(fit(ctx, "NULL: no certificate asserts a policy.", treeW), treeX, y);
    ctx.fillText(fit(ctx, "Valid because none is required.", treeW), treeX, y + 44);
    return;
  }
  const { nodes, slots } = layoutTree(tree);
  const nodeW = Math.max(46, Math.min(narrow ? 78 : 132, treeW / slots - 8));
  const nodeH = narrow ? 44 : 46;
  const step = slots > 1 ? (treeW - nodeW) / (slots - 1) : 0;
  const centre = (item) => ({
    x: treeX + (slots > 1 ? item.x * step : (treeW - nodeW) / 2) + nodeW / 2,
    y: top + item.node.depth * rowH + boxH / 2,
  });
  ctx.strokeStyle = soft;
  ctx.lineWidth = 1.5;
  nodes.forEach((item) => {
    if (!item.parent) return;
    const a = centre(item.parent), b = centre(item);
    ctx.beginPath();
    ctx.moveTo(a.x, a.y + nodeH / 2);
    ctx.bezierCurveTo(a.x, a.y + rowH / 2, b.x, b.y - rowH / 2, b.x, b.y - nodeH / 2);
    ctx.stroke();
  });
  nodes.forEach((item) => {
    const c = centre(item);
    const isAny = item.node.policy === ANY;
    const colour = css(isAny ? "--any" : "--accent");
    roundRect(ctx, c.x - nodeW / 2, c.y - nodeH / 2, nodeW, nodeH, 8);
    ctx.fillStyle = css("--card");
    ctx.fill();
    ctx.strokeStyle = colour;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.textAlign = "center";
    ctx.fillStyle = colour;
    ctx.font = `600 ${narrow ? 12 : 14}px ${font}`;
    ctx.fillText(fit(ctx, shortPolicy(item.node.policy), nodeW - 8), c.x, c.y - 9);
    ctx.fillStyle = soft;
    ctx.font = `11px ${font}`;
    const expected = item.node.expected.map(shortPolicy).join(", ");
    ctx.fillText(fit(ctx, "expects " + expected, nodeW - 8), c.x, c.y + 10);
    ctx.textAlign = "left";
  });
}

function describeTree(tree) {
  if (!tree) return "The policy tree is empty.";
  const parts = [];
  (function walk(node) {
    parts.push(`depth ${node.depth} ${shortPolicy(node.policy)}`);
    node.children.forEach(walk);
  })(tree);
  return "Policy tree nodes: " + parts.join("; ") + ".";
}

function render() {
  const example = state.data.examples[state.example];
  document.querySelectorAll("#tabs button").forEach((button, i) => {
    button.setAttribute("aria-selected", String(i === state.example));
    button.tabIndex = i === state.example ? 0 : -1;
  });
  $("title").textContent = example.title;
  $("text").textContent = example.text;
  const flags = Object.entries(example.flags).map(([k, v]) =>
    k + "=" + (Array.isArray(v) ? v.map(shortPolicy).join(",") : v));
  const when = new Date(example.at * 1000).toISOString().slice(0, 10);
  $("meta").textContent = `Corpus case ${example.id}. Validated at ${when}` +
    (flags.length ? ` with ${flags.join(", ")}` : " with default options") +
    ". Resulting policies: " +
    (example.user_policies.map(shortPolicy).join(", ") || "none") + ".";
  $("view").setAttribute("aria-label",
    "Certification path: " + example.path.map((c) => commonName(c.subject)).join(", then ") +
    ". " + describeTree(example.policy_tree));

  const used = new Set();
  example.path.forEach((cert) => (function walk(node) {
    if (!node) return;
    used.add(node.policy);
    node.expected.forEach((p) => used.add(p));
    node.children.forEach(walk);
  })(cert.tree_after));
  const legend = $("legend");
  legend.textContent = "";
  [...used].sort().forEach((oid, i) => {
    if (i) legend.append(", ");
    legend.append(shortPolicy(oid) + " = ");
    const code = document.createElement("code");
    code.textContent = oid;
    legend.append(code);
  });
  if (!used.size) legend.textContent = "No policy identifiers appear in this path.";

  const body = document.querySelector("#state tbody");
  body.textContent = "";
  example.path.forEach((cert) => {
    const row = body.insertRow();
    row.insertCell().textContent = commonName(cert.subject);
    ["explicit_policy", "policy_mapping", "inhibit_any_policy", "max_path_length"].forEach((key) => {
      const cell = row.insertCell();
      cell.className = "num";
      cell.textContent = cert.state[key];
    });
  });

  const pick = $("pick");
  pick.textContent = "";
  example.path.forEach((cert, i) => {
    const option = document.createElement("option");
    option.value = String(i);
    option.textContent = `${i}: ${commonName(cert.subject)} (${cert.role})`;
    pick.append(option);
  });
  pick.value = String(state.cert);
  renderDetail();
  draw();
}

function renderDetail() {
  const cert = state.data.examples[state.example].path[state.cert];
  const detail = $("detail");
  detail.textContent = "";
  const rows = [["Subject", cert.subject], ["Issuer", cert.issuer], ["Serial", cert.serial],
    ["Valid", cert.not_before + " to " + cert.not_after], ["Public key", cert.key],
    ["Signature", cert.signature], ["SHA-256", cert.sha256]];
  cert.extensions.forEach((e) => rows.push([e.name + (e.critical ? " (critical)" : ""), e.value]));
  rows.forEach(([name, value]) => {
    const dt = document.createElement("dt");
    dt.textContent = name;
    const dd = document.createElement("dd");
    dd.textContent = value;
    detail.append(dt, dd);
  });
}

function select(index) {
  state.example = index;
  state.cert = state.data.examples[index].path.length - 1;
  render();
}

function start(data) {
  state.data = data;
  const tabs = $("tabs");
  data.examples.forEach((example, i) => {
    const button = document.createElement("button");
    button.type = "button";
    button.setAttribute("role", "tab");
    button.textContent = example.title;
    button.addEventListener("click", () => select(i));
    button.addEventListener("keydown", (event) => {
      const delta = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
      if (!delta) return;
      const next = (i + delta + data.examples.length) % data.examples.length;
      select(next);
      tabs.children[next].focus();
    });
    tabs.append(button);
  });
  $("pick").addEventListener("change", (event) => {
    state.cert = Number(event.target.value);
    renderDetail();
    draw();
  });
  $("view").addEventListener("click", (event) => {
    const rect = event.target.getBoundingClientRect();
    const x = event.clientX - rect.left, y = event.clientY - rect.top;
    const hit = state.boxes.find((b) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h);
    if (!hit) return;
    state.cert = hit.index;
    $("pick").value = String(hit.index);
    renderDetail();
    draw();
  });
  window.addEventListener("resize", draw);
  select(0);
}

fetch("data.json")
  .then((response) => {
    if (!response.ok) throw new Error("HTTP " + response.status);
    return response.json();
  })
  .then(start)
  .catch((error) => {
    $("title").textContent = "Could not load data.json";
    $("text").textContent = String(error);
  });
