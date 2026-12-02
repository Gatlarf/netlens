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

const DRAW = { stats, bars, list, table };

/** The cards of one answer as one element (or null when there are none); an unknown card type is skipped. */
export function renderCards(cards) {
  const parts = (Array.isArray(cards) ? cards : []).map((c) => { try { return DRAW[c.type] ? DRAW[c.type](c) : null; } catch (e) { return null; } }).filter(Boolean);
  return parts.length ? h("div", { class: "ac" }, ...parts) : null;
}
