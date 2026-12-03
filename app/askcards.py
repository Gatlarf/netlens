"""Visual answers for Ask: small cards (numbers, bars, lists, a table) next to the sentences.

The cards are built HERE from the results of the tools the answer is based on, never written by the language model: it costs no extra
tokens, a model cannot invent a number in a card, and the same cards appear with the built-in logic. Each card is plain data
(type, title, items) that the browser draws with its own components; there is no markup in it.

Card types
  stats  {"items": [{"label", "value", "tone"}]}                        a row of big numbers
  bars   {"title", "items": [{"label", "value", "max", "text", "tone"}]} a ranked list with bars
  list   {"title", "items": [{"text", "sub", "tone"}], "more": N}       short lines (problems, incidents)
  graph  {"title", "unit", "start", "end", "series": [{"label", "points": [[t, v]]}]}   a line graph of a reading over time (at most 4 lines, 60 points)
  table  {"title", "columns": [...], "rows": [[...]], "more": N}        devices
`tone` is "ok", "warn", "bad" or absent. Lists are cut to a few rows (`more` tells how many are left); long texts are cut.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

log = logging.getLogger(__name__)

MAX_ROWS = 8                  # rows shown in a list, bars or table
MAX_CARDS = 4                 # cards under one answer
TEXT = 140


def _t(value: Any, n: int = TEXT) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _when(iso: Any) -> str:
    return _t(str(iso or "")[:16].replace("T", " ") + (" UTC" if iso else ""))


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _cut(items: list, n: int = MAX_ROWS) -> tuple[list, int]:
    return items[:n], max(0, len(items) - n)


def _stats(*pairs) -> dict | None:
    items = [{"label": label, "value": _t(value, 24), **({"tone": tone} if tone else {})} for label, value, tone in pairs if value not in (None, "")]
    return {"type": "stats", "items": items} if items else None


def _list(title: str, rows: list[dict], more: int = 0) -> dict | None:
    return {"type": "list", "title": title, "items": rows, "more": more} if rows else None


def _bars(title: str, rows: list[dict], more: int = 0) -> dict | None:
    return {"type": "bars", "title": title, "items": rows, "more": more} if rows else None


# ----------------------------------------------------------------------------- one builder per tool
def _overview(r: dict) -> list:
    score = (r.get("health_score") or {}).get("network")
    tone = None if score is None else "ok" if score >= 80 else "warn" if score >= 60 else "bad"
    offline, down, attention = r.get("offline_devices") or [], r.get("services_down") or [], r.get("needs_attention") or []
    out = [_stats(("Online", f"{r.get('online')} of {r.get('devices')}", "bad" if offline else "ok"), ("Health score", score, tone),
                  ("Offline", len(offline), "bad" if offline else None), ("Services down", len(down), "bad" if down else None))]
    rows, more = _cut([{"text": _t(i.get("text")), "tone": i.get("level") if i.get("level") in ("warn", "bad") else "warn"} for i in attention])
    out.append(_list("Needs attention", rows, more))
    return out


def _offline_now(r: dict) -> list:
    rows, more = _cut([{"text": _t(d["name"], 60), "sub": "last seen " + _when(d.get("last_seen")), "tone": "bad" if d.get("always_on") else "warn"} for d in r.get("offline") or []])
    return [_list(f"Offline now ({len(r.get('offline') or [])})", rows, more)]


def _availability(r: dict) -> list:
    s = r.get("summary") or {}
    out = [_stats((f"Devices up, {r.get('days')} days", f"{s.get('devices_availability')}%" if s.get("devices_availability") is not None else None, None),
                  ("With outages", s.get("with_outages"), "warn" if s.get("with_outages") else "ok"))]
    rows = [{"label": _t(d["name"], 60), "value": d["availability_pct"], "max": 100, "text": f"{d['availability_pct']}% · {d['outages']} outage{'s' if d['outages'] != 1 else ''}",
             "tone": "bad" if d["availability_pct"] < 95 else "warn"} for d in r.get("least_available") or []]
    rows, more = _cut(rows)
    out.append(_bars("Least available", rows, more))
    srows, smore = _cut([{"text": _t(x["name"], 60) + " (service)", "sub": f"{x['availability_pct']}% · down {_t(x['down'], 30)}", "tone": "warn"} for x in r.get("services_with_outages") or []], 4)
    out.append(_list("Services with outages", srows, smore))
    return out


def _response_times(r: dict) -> list:
    rows = [{"label": _t(d["name"], 60), "value": d["avg_ms"], "text": f"{d['avg_ms']:g} ms · worst {d['max_ms']:g}"} for d in r.get("devices") or []]
    rows += [{"label": _t(s["name"], 50) + " (service)", "value": s["avg_ms"], "text": f"{s['avg_ms']:g} ms · worst {s['max_ms']:g}"} for s in r.get("services") or []]
    rows, more = _cut(rows)
    top = max((x["value"] for x in rows), default=0) or 1
    for x in rows:
        x["max"] = top
    return [_bars(f"{'Fastest' if r.get('order') == 'fastest' else 'Slowest'} responses, {r.get('days')} days", rows, more)]


def _disks(r: dict) -> list:
    def tone(days):
        return "bad" if days is not None and days < 30 else "warn" if days is not None and days < 90 else None
    rows = [{"label": _t(f"{d['device']} {d['disk']}", 60), "value": d["used_pct"], "max": 100, "text": f"{d['used_pct']:g}% · full in {d['full_in_days']} d", "tone": tone(d["full_in_days"])} for d in r.get("filling_up") or []]
    rows += [{"label": _t(m["device"], 50) + " (memory)", "value": m["used_pct"], "max": 100,
              "text": f"{m['used_pct']:g}%" + (f" · out in {m['out_of_memory_in_days']} d" if m.get("out_of_memory_in_days") is not None else ""), "tone": tone(m.get("out_of_memory_in_days")) or "warn"} for m in r.get("memory_rising") or []]
    rows, more = _cut(rows)
    return [_bars("Filling up", rows, more)]


HEALTH_TITLES = {"mem_pct": "Memory in use", "cpu_pct": "Processor busy", "disk_pct": "Disk usage", "temp_c": "Temperature", "battery_pct": "Battery"}


def _health(r: dict) -> list:
    if r.get("metric") not in HEALTH_TITLES:
        return []
    limits = {(p["device"], p.get("label") or ""): p["level"] for p in r.get("past_their_limit") or []}
    rows = []
    for x in r.get("readings") or []:
        unit = x.get("unit") or ""
        level = limits.get((x["device"], x.get("label") or ""))
        rows.append({"label": _t(x["device"] + (" " + x["label"] if x.get("label") else ""), 60), "value": x["value"], "max": 100 if unit == "%" else None, "text": f"{x['value']:g}{unit}",
                     "tone": "bad" if level in ("critical", "bad", "crit") else "warn" if level else None})
    rows, more = _cut(rows)
    top = max((x["value"] for x in rows), default=0) or 1
    for x in rows:
        x["max"] = x["max"] or top
    return [_bars(HEALTH_TITLES[r["metric"]], rows, more)]


def _incidents(r: dict) -> list:
    rows, more = _cut([{"text": _t(i["title"], 90), "sub": _when(i.get("start")) + ("" if i.get("resolved") else " · ongoing"), "tone": None if i.get("resolved") else "warn"} for i in r.get("incidents") or []], 6)
    return [_list("Incidents", rows, more)]


def _services(r: dict) -> list:
    down = r.get("down") or []
    return [_stats(("Service checks", r.get("total"), None), ("Down", len(down), "bad" if down else "ok")),
            _list("Down", [{"text": _t(n, 60), "tone": "bad"} for n in down[:MAX_ROWS]], max(0, len(down) - MAX_ROWS))]


def _new_devices(r: dict) -> list:
    rows, more = _cut([{"text": _t(d["name"], 60), "sub": _t(d.get("vendor") or "") + (" · " if d.get("vendor") else "") + _when(d.get("first_seen")), "tone": None} for d in r.get("new_devices") or []])
    return [_list(f"New devices ({len(r.get('new_devices') or [])})", rows, more)]


def _devices_table(title: str, devices: list[dict], total: int) -> dict | None:
    rows = [[_t(d.get("name"), 40), _t(d.get("type") or "", 20), _t(d.get("ip") or "", 40), "online" if d.get("online") else "offline"] for d in devices[:MAX_ROWS]]
    if not rows:
        return None
    return {"type": "table", "title": title, "columns": ["Name", "Type", "Address", "State"], "rows": rows, "more": max(0, total - len(rows)), "tones": ["" if d.get("online") else "bad" for d in devices[:MAX_ROWS]]}


def _search_devices(r: dict) -> list:
    n = r.get("count") or 0
    return [_devices_table(f"{n} device{'s' if n != 1 else ''}", r.get("devices") or [], n)]


def _counts(r: dict) -> list:
    groups = r.get("groups") or []
    rows, more = _cut([{"label": _t(g["name"], 50), "value": g["devices"], "max": max(x["devices"] for x in groups) or 1, "text": f"{g['devices']} · {g['online']} online"} for g in groups])
    return [_bars(f"{r.get('total')} devices by {r.get('by')}", rows, more)]


def _device(r: dict) -> list:
    if "devices" in r:
        return [_devices_table("Devices", [{"name": d["name"], "online": d.get("online")} for d in r["devices"]], len(r["devices"]))]
    if "name" not in r or "proxy_sites" in r:
        return []
    avail = r.get("availability_7d_pct")
    out = [_stats(("State", "online" if r.get("online") else "offline", "ok" if r.get("online") else "bad"), ("Up, 7 days", f"{avail:g}%" if avail is not None else None, None),
                  ("Outages, 7 days", r.get("outages_7d") if avail is not None else None, "warn" if r.get("outages_7d") else None))]
    svc = [{"text": _t(s["name"], 50), "sub": "up" if s.get("up") else "down" if s.get("up") is False else "unknown", "tone": None if s.get("up") else "bad" if s.get("up") is False else "warn"} for s in r.get("services") or []]
    rows, more = _cut(svc, 6)
    out.append(_list("Services", rows, more))
    return out


def _metric(r: dict) -> list:
    g = r.get("_graph")
    if not isinstance(g, dict):
        return []
    series = [{"label": _t(x["label"], 60), "points": [[int(t), v] for t, v in x["points"][-60:]]} for x in g.get("series") or [] if len(x.get("points") or []) >= 3][:4]
    return [{"type": "graph", "title": _t(g.get("title"), 60), "unit": _t(g.get("unit"), 12), "start": g.get("start"), "end": g.get("end"), "series": series}] if series else []


BUILDERS: dict[str, Callable[[dict], list]] = {
    "overview": _overview, "offline_now": _offline_now, "availability": _availability, "response_times": _response_times, "disks": _disks, "health": _health,
    "incidents": _incidents, "services": _services, "new_devices": _new_devices, "search_devices": _search_devices, "counts": _counts, "device": _device, "metric": _metric,
}


def build(results: list[tuple[str, dict]]) -> list[dict]:
    """The cards for the tool results an answer is based on (at most four; the newest results count most). A tool without a builder, an error or an
    empty result gives none, and a builder that fails is skipped: the sentences are always there."""
    cards: list[dict] = []
    for tool, result in reversed(results[-2:]):
        builder = BUILDERS.get(tool)
        if not builder or not isinstance(result, dict) or result.get("error"):
            continue
        try:
            cards = [c for c in builder(result) if c] + cards
        except Exception:  # noqa: BLE001 - a card is a bonus
            log.debug("ask card for %s failed", tool, exc_info=True)
    seen, out = set(), []
    for c in cards:
        key = (c["type"], c.get("title"))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out[-MAX_CARDS:]


# ----------------------------------------------------------------------------- follow-up questions (buttons under the answer)
DISK_METRICS = {"disk_pct", "disk_free_b"}
MORE_ABOUT = {"mem_pct": "memory", "swap_pct": "memory", "cpu_pct": "processor", "load1": "processor"}


def followups(results: list[tuple[str, dict]]) -> list[str]:
    """Questions worth asking next, as ready-made buttons: the answer says WHICH machine has a full disk, the button asks WHAT is using the space.
    Each is a question the built-in logic and the language model can both answer with the tools that exist (storage_use, host_activity)."""
    out: list[str] = []

    def add(text: str) -> None:
        if text not in out:
            out.append(text)

    for tool, r in reversed(results[-2:]):
        if not isinstance(r, dict) or r.get("error"):
            continue
        devices: list[tuple[str, str]] = []               # (kind, device)
        if tool == "metric" and r.get("metric") in DISK_METRICS | set(MORE_ABOUT):
            kind = "disk" if r["metric"] in DISK_METRICS else MORE_ABOUT[r["metric"]]
            devices = [(kind, v["device"]) for v in r.get("values") or [] if v.get("device")]
        elif tool == "disks":
            devices = [("disk", d["device"]) for d in r.get("filling_up") or []]
        elif tool == "health" and r.get("metric") in ("disk_pct", "mem_pct", "cpu_pct"):
            kind = {"disk_pct": "disk", "mem_pct": "memory", "cpu_pct": "processor"}[r["metric"]]
            devices = [(kind, x["device"]) for x in r.get("readings") or []]
        for kind, device in devices[:2]:
            name = _t(device, 60)
            add(f"What is using the disk space on {name}?" if kind == "disk" else f"What is using the {kind} on {name}?")
    return out[:3]
