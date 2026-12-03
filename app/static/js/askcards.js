// The small cards under an answer of Ask (numbers, bars, short lists, a device table). The server builds them from the data the answer is
// based on (app/askcards.py); this draws them. Text only: nothing in a card is ever put in as HTML.
import { h } from "./util.js";

const TONES = ["ok", "warn", "bad"];
const tone = (t) => (TONES.includes(t) ? ` ac-${t}` : "");
const more = (n) => (n > 0 ? h("p", { class: "ac-more" }, `+ ${n} more`) : null);

function stats(card) {
  return h("div", { class: "ac-stats" }, ...card.items.map((i) => h("div", { class: `ac-stat${tone(i.tone)}` }, h("b", {}, String(i.value)), h("span", {}, i.label))));
}

function bars(card) {
  const rows = card.items.map((i) => {
    const pct = i.max ? Math.max(2, Math.min(100, (Number(i.value) / Number(i.max)) * 100)) : 0;
    return h("li", { class: `ac-bar${tone(i.tone)}` }, h("span", { class: "ac-label", title: i.label }, i.label),
      h("span", { class: "ac-track", "aria-hidden": "true" }, h("i", { style: `width:${pct.toFixed(1)}%` })), h("span", { class: "ac-value" }, i.text));
  });
  return h("div", { class: "ac-block" }, h("h4", {}, card.title), h("ul", { class: "ac-bars" }, ...rows), more(card.more));
}

function list(card) {
  const rows = card.items.map((i) => h("li", { class: tone(i.tone).trim() }, h("span", {}, i.text), i.sub ? h("small", {}, i.sub) : null));
  return h("div", { class: "ac-block" }, h("h4", {}, card.title), h("ul", { class: "ac-list" }, ...rows), more(card.more));
}

function table(card) {
  const head = h("tr", {}, ...card.columns.map((c) => h("th", {}, c)));
  const body = card.rows.map((r, n) => h("tr", { class: tone((card.tones || [])[n]).trim() }, ...r.map((c) => h("td", {}, c))));
  return h("div", { class: "ac-block" }, h("h4", {}, card.title), h("div", { class: "ac-tablewrap" }, h("table", { class: "ac-table" }, h("thead", {}, head), h("tbody", {}, ...body))), more(card.more));
}

const NS = "http://www.w3.org/2000/svg";
const svg = (tag, attrs = {}, ...kids) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v); kids.forEach((c) => c && el.append(c)); return el; };
const clock = (t, days) => { const d = new Date(t * 1000); const hm = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`; return days >= 0.9 ? `${d.getDate()}/${d.getMonth() + 1} ${hm}` : hm; };
const nice = (v) => (Math.abs(v) >= 100 ? v.toFixed(0) : Number(v.toFixed(1)).toString());

// a line graph of a reading over time: up to four lines, the scale follows the range of the data (a percentage never leaves 0-100)
function graph(card) {
  const W = 320, H = 96, L = 30, R = 6, T = 6, B = 16;
  const all = card.series.flatMap((x) => x.points.map((p) => p[1]));
  let lo = Math.min(...all), hi = Math.max(...all);
  const pad = Math.max((hi - lo) * 0.15, card.unit === "%" ? 2 : (Math.abs(hi) || 1) * 0.02);       // the range of the data, so a trend is visible; a percentage stays within 0-100
  lo -= pad; hi += pad;
  if (card.unit === "%") { lo = Math.max(0, lo); hi = Math.min(100, hi); }
  const t0 = card.start ?? Math.min(...card.series.map((x) => x.points[0][0])), t1 = card.end ?? Math.max(...card.series.map((x) => x.points[x.points.length - 1][0]));
  const X = (t) => L + ((t - t0) / ((t1 - t0) || 1)) * (W - L - R), Y = (v) => T + (1 - (v - lo) / ((hi - lo) || 1)) * (H - T - B);
  const days = (t1 - t0) / 86400;
  const lines = card.series.map((x, n) => svg("polyline", { class: `ac-line ac-s${n}`, fill: "none", points: x.points.map((p) => `${X(p[0]).toFixed(1)},${Y(p[1]).toFixed(1)}`).join(" ") }));
  const label = (x, y, text, anchor) => { const el = svg("text", { x, y, "text-anchor": anchor, class: "ac-axis" }); el.textContent = text; return el; };
  const chart = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "ac-graph", role: "img", "aria-label": `${card.title}, ${card.series.map((x) => x.label).join(", ")}` },
    svg("line", { x1: L, x2: W - R, y1: Y(hi), y2: Y(hi), class: "ac-grid" }), svg("line", { x1: L, x2: W - R, y1: Y(lo), y2: Y(lo), class: "ac-grid" }),
    label(L - 4, Y(hi) + 3, nice(hi), "end"), label(L - 4, Y(lo) + 3, nice(lo), "end"), label(L, H - 3, clock(t0, days), "start"), label(W - R, H - 3, clock(t1, days), "end"), ...lines);
  const legend = h("ul", { class: "ac-legend" }, ...card.series.map((x, n) => h("li", {}, h("i", { class: `ac-s${n}` }), h("span", { title: x.label }, x.label), h("b", {}, `${nice(x.points[x.points.length - 1][1])}${card.unit ? " " + card.unit : ""}`))));
  return h("div", { class: "ac-block" }, h("h4", {}, card.title + (card.unit ? ` (${card.unit})` : "")), chart, legend);
}

const DRAW = { stats, bars, list, table, graph };

/** The cards of one answer as one element (or null when there are none); an unknown card type is skipped. */
export function renderCards(cards) {
  const parts = (Array.isArray(cards) ? cards : []).map((c) => { try { return DRAW[c.type] ? DRAW[c.type](c) : null; } catch (e) { return null; } }).filter(Boolean);
  return parts.length ? h("div", { class: "ac" }, ...parts) : null;
}

/** Ready-made next questions as small buttons; `onAsk(question)` asks one. Null when there are none. */
export function renderFollowups(questions, onAsk) {
  const list = (Array.isArray(questions) ? questions : []).filter((q) => typeof q === "string" && q).slice(0, 3);
  return list.length ? h("div", { class: "ac-next" }, ...list.map((q) => h("button", { type: "button", class: "btn ghost", onclick: () => onAsk(q) }, q))) : null;
}
