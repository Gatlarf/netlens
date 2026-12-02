"""Insights (a paid feature, see app/insights.py): questions, incidents, unusual readings, predictions, unknown devices, post-mortems."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app import aireport, anomaly, asklog, causes, visuals, relevance, ask, forecast, identify, incidents, insights, investigate, modelcheck, postmortem
from app import engineer
from app.api.devices import get_conn

router = APIRouter(prefix="/api", tags=["insights"])
_CACHE: dict[str, tuple[float, Any]] = {}


def _allowed(conn) -> None:
    if not insights.allowed(conn):
        raise HTTPException(status_code=402, detail="Insights need a licence or the free trial (Settings → Licence)")


def _cached(conn, key: str, make, ttl: float = 90.0):
    from app import tsdb

    full = tsdb.db_file(conn) + key
    hit = _CACHE.get(full)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    value = make()
    _CACHE[full] = (time.monotonic(), value)
    return value


def _overview(conn, include_all: bool = False) -> dict[str, Any]:
    state = insights.status(conn)
    keep = None if include_all else relevance.important_ids(conn)
    out: dict[str, Any] = {"status": state, "presets": [{"id": p["id"], "text": p["text"]} for p in ask.PRESETS]}
    if not state["allowed"]:
        return out
    out["incidents"] = [{k: i[k] for k in ("id", "start", "end", "title", "summary", "devices", "device_count", "device_ids", "cause", "resolved", "ongoing")} for i in incidents.incidents(conn, 7, only=keep)[:30]]
    out["anomalies"] = _cached(conn, "anomalies", lambda: [{**a, "text": anomaly.describe(a)} for a in anomaly.scan(conn)])
    out["anomalies"] = [a for a in out["anomalies"] if keep is None or a.get("device_id") is None or a["device_id"] in keep][:30]
    out["predictions"] = {"disks": [f for f in forecast.cached(conn) if f["days_to_full"] is not None][:20], "memory": forecast.memory_trends(conn)[:20]}
    out["unknown_devices"] = identify.unknown_devices(conn, 50)
    return out


@router.get("/insights")
def get_insights(include_all: bool = False, conn=Depends(get_conn)) -> dict[str, Any]:
    """`include_all`: also the phones, tablets and other devices that come and go (by default only the devices that should always be on count)."""
    return _overview(conn, include_all)


class Question(BaseModel):
    question: str = Field(max_length=500)
    mode: Literal["auto", "rules", "model"] = "auto"
    include_all: bool = False                      # also phones, tablets and other devices that come and go


@router.post("/insights/ask")
async def ask_question(body: Question, conn=Depends(get_conn)) -> dict:
    _allowed(conn)
    return await asyncio.to_thread(lambda: ask.answer(conn, body.question, mode=body.mode, scope="all" if body.include_all else "important"))


class MissLog(BaseModel):
    enabled: bool


@router.get("/insights/ask/misses")
def ask_misses(conn=Depends(get_conn)) -> dict:
    """The questions nobody could answer (administrators only: the default for everything not listed as readable by a viewer)."""
    return {"enabled": asklog.enabled(conn), "items": asklog.items(conn)}


@router.put("/insights/ask/misses")
def ask_misses_switch(body: MissLog, conn=Depends(get_conn)) -> dict:
    asklog.set_enabled(conn, body.enabled)
    return {"enabled": asklog.enabled(conn)}


@router.delete("/insights/ask/misses")
def ask_misses_clear(conn=Depends(get_conn)) -> dict:
    return {"removed": asklog.clear(conn)}


@router.post("/insights/incidents/{incident_id}/words")
async def incident_words(incident_id: int, conn=Depends(get_conn)) -> dict:
    """The incident in the language model's words (the plain summary stays when there is no model)."""
    _allowed(conn)
    found = next((i for only in (relevance.important_ids(conn), None) for i in incidents.incidents(conn, 30, only=only) if i["id"] == incident_id), None)
    if found is None:
        raise HTTPException(status_code=404, detail="that incident is no longer in the list")
    text = await asyncio.to_thread(incidents.narrate, conn, found)
    return {"text": text or found["summary"], "source": "model" if text else "rules"}


@router.get("/insights/incidents/{incident_id}/investigate")
async def investigate_incident(incident_id: int, words: bool = False, conn=Depends(get_conn)) -> dict:
    """What happened in an incident, how it built up and whether anybody was told: worked out from the data; with `words` the model may phrase it."""
    _allowed(conn)
    out = await asyncio.to_thread(investigate.investigate, conn, incident_id)
    if out is None:
        raise HTTPException(status_code=404, detail="that incident is no longer in the list")
    if words:
        out["words"] = await asyncio.to_thread(investigate.narrate, conn, out)
    return out


@router.get("/insights/devices/{device_id}/causes")
async def device_causes(device_id: int, at: str | None = None, hours: float = 6, conn=Depends(get_conn)) -> dict:
    """What changed shortly before an outage of a device (the latest one unless `at` is given): suspects ranked by closeness in time and relation."""
    _allowed(conn)
    if at is not None and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", at):
        raise HTTPException(status_code=400, detail="at must look like 2026-11-08T19:15:00Z")
    out = await asyncio.to_thread(causes.before, conn, device_id, at, hours)
    if out is None:
        raise HTTPException(status_code=404, detail="no such device")
    return out


@router.get("/insights/devices/{device_id}/impact")
async def device_impact(device_id: int, conn=Depends(get_conn)) -> dict:
    """What depends on a device: the devices below it level by level, its containers and service checks (\"is it safe to reboot this?\")."""
    _allowed(conn)
    out = await asyncio.to_thread(causes.impact, conn, device_id)
    if out is None:
        raise HTTPException(status_code=404, detail="no such device")
    return out


@router.get("/insights/incidents/{incident_id}/cascade")
async def incident_cascade(incident_id: int, conn=Depends(get_conn)) -> dict:
    """An incident as a cascade through the network tree: who went wrong when and who came back when (seconds from the start), for the replay."""
    _allowed(conn)
    out = await asyncio.to_thread(visuals.cascade, conn, incident_id)
    if out is None:
        raise HTTPException(status_code=404, detail="that incident is no longer in the list")
    return out


@router.get("/insights/identify/{device_id}")
async def identify_device(device_id: int, conn=Depends(get_conn)) -> dict:
    _allowed(conn)
    out = await asyncio.to_thread(identify.suggest, conn, device_id)
    if out is None:
        raise HTTPException(status_code=404, detail="no such device")
    return out


@router.get("/insights/postmortem/{run_id}")
async def get_postmortem(run_id: int, words: bool = False, conn=Depends(get_conn)) -> dict:
    _allowed(conn)
    out = await asyncio.to_thread(postmortem.postmortem, conn, run_id)
    if out is None:
        raise HTTPException(status_code=404, detail="no such run")
    if words:
        text = await asyncio.to_thread(postmortem.narrate, conn, out)
        out["words"] = text
    return out


class SettingsBody(BaseModel):
    llm: bool | None = None
    visual: bool | None = None


@router.put("/insights/settings")
def put_settings(body: SettingsBody, conn=Depends(get_conn)) -> dict:
    _allowed(conn)
    if body.llm is not None:
        insights.set_llm_wanted(conn, body.llm)
    if body.visual is not None:
        insights.set_visual_wanted(conn, body.visual)
    return _overview(conn)["status"]


@router.post("/insights/model-check")
async def model_check(conn=Depends(get_conn)) -> dict:
    """Five small exams that show whether the connected language model is reliable enough (takes a minute with a slow model)."""
    _allowed(conn)
    if not insights.llm_ready(conn) and not engineer.settings(conn)["url"]:
        raise HTTPException(status_code=409, detail="connect a language model first (Settings → AI)")
    return await asyncio.to_thread(modelcheck.run, conn)


class ReportBody(BaseModel):
    period: Literal["6h", "24h", "3d", "7d"] = "24h"
    use_model: bool = True
    include_all: bool = False                      # also phones, tablets and other devices that come and go


@router.get("/insights/report")
def get_report(period: Literal["6h", "24h", "3d", "7d"] = "24h", include_all: bool = False, conn=Depends(get_conn)) -> dict[str, Any]:
    """The latest written report of the period (or None) and, always, the findings of right now."""
    _allowed(conn)
    scope = "all" if include_all else "important"
    facts = aireport.collect(conn, period, scope=scope)
    return {"status": insights.status(conn), "periods": aireport.PERIODS, "report": aireport.latest(conn, period, scope), "now": {**facts, "lines": aireport.plain_lines(facts)}}


@router.post("/insights/report")
async def make_report(body: ReportBody, conn=Depends(get_conn)) -> dict[str, Any]:
    """Write the report of a period. With a language model it can take a minute; without one it is the findings, at once."""
    _allowed(conn)
    return await asyncio.to_thread(aireport.write, conn, body.period, None, None, body.use_model, "all" if body.include_all else "important")
