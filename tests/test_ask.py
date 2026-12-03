import json
from datetime import datetime, timezone

import pytest

from app import ask, licence
from app.db import add_event, connect, init_db

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def conn(tmp_path, monkeypatch):
    c = connect(tmp_path / "ask.db")
    init_db(c)
    monkeypatch.setattr(licence, "allows", lambda conn, feature, now=None: True)
    for i, (name, ip, online) in enumerate([("nas", "192.168.1.20", 1), ("printer", "192.168.1.30", 0), ("cam1", "192.168.1.31", 1)], 1):
        c.execute("INSERT INTO devices (id, mac, primary_ip, hostname, online, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, '2026-10-31T00:00:00Z', '2026-11-01T11:00:00Z')", (i, f"aa:bb:cc:dd:ee:0{i}", ip, name, online))
    c.commit()
    add_event(c, "device_offline", "printer is offline", device_id=2, now="2026-11-01T10:00:00Z")
    yield c
    c.close()


def test_without_a_model_questions_are_matched_by_their_words(conn):
    a = ask.answer(conn, "What is wrong right now?", NOW)
    assert a["source"] == "rules" and a["tools"] == ["overview"] and "2 of 3 devices are online" in a["answer"] and "printer" in a["answer"]
    assert ask.answer(conn, "which new devices appeared this week", NOW)["tools"] == ["new_devices"]
    assert ask.answer(conn, "any disks filling up?", NOW)["tools"] == ["disks"]
    assert ask.answer(conn, "", NOW)["tools"] == []


def test_a_question_it_does_not_understand_is_not_answered_with_something_else(conn):
    a = ask.answer(conn, "Which colour is the sky above the garden?", NOW)
    assert a["understood"] is False and a["tools"] == [] and "language model" in a["answer"] and "online" not in a["answer"]


def test_response_times_come_from_the_checks(conn):
    for i, (dev, ms) in enumerate([(1, 2.0), (1, 4.0), (1, 3.0), (3, 40.0), (3, 60.0), (3, 50.0), (2, 1.0)]):
        conn.execute("INSERT INTO checks (device_id, ts, up, rtt_ms) VALUES (?, ?, 1, ?)", (dev, f"2026-10-31T10:0{i}:00Z", ms))
    conn.commit()
    a = ask.answer(conn, "Which device has the highest average response time?", NOW)
    assert a["tools"] == ["response_times"] and a["answer"].splitlines()[1].startswith("cam1: 50.0 ms") and "printer" not in a["answer"]       # three measurements are needed
    b = ask.answer(conn, "which device is the fastest to respond?", NOW)
    assert b["answer"].splitlines()[1].startswith("nas: 3.0 ms")


def test_a_device_name_wins_over_keywords(conn):
    a = ask.answer(conn, "is the printer down?", NOW)
    assert a["tools"] == ["device"] and a["answer"].startswith("printer is offline")


def test_the_model_chooses_tools_sees_placeholders_and_the_answer_gets_the_real_names_back(conn):
    sent = []

    def model(messages):
        sent.append(messages[-1]["content"])
        if len(sent) == 1:
            assert "printer" not in messages[1]["content"]                       # the question reached the model without the name
            return json.dumps({"tool": "device", "args": {"name": "<device1>"}})
        return json.dumps({"answer": "<device1> is offline since 10:00."})

    a = ask.answer(conn, "what is up with the printer?", NOW, ask=model)
    assert a["source"] == "model" and a["tools"] == ["device"] and a["answer"] == "printer is offline since 10:00."
    assert "192.168.1.30" not in sent[1] and "printer" not in sent[1]            # the tool result was anonymised as well


def test_a_confused_or_failing_model_falls_back_to_the_plain_answer(conn):
    assert ask.answer(conn, "what is wrong?", NOW, ask=lambda m: "I think so")["source"] == "rules"

    def broken(m):
        raise RuntimeError("down")

    assert ask.answer(conn, "what is wrong?", NOW, ask=broken)["source"] == "rules"
    assert ask.answer(conn, "what is wrong?", NOW, ask=lambda m: json.dumps({"tool": "rm -rf", "args": {}}))["source"] == "rules"
    for odd in (["overview"], {"x": 1}, 7, None, True):          # a model may send anything as the tool name
        assert ask.answer(conn, "what is wrong?", NOW, ask=lambda m, odd=odd: json.dumps({"tool": odd, "args": {}}))["source"] == "rules"
    for args in ("text", [1, 2], 5, {"days": {"x": 1}}, {"device": ["a"]}, {"days": "999999999999999999999"}):      # and anything as the arguments
        assert ask.answer(conn, "what is wrong?", NOW, ask=lambda m, args=args: json.dumps({"tool": "events", "args": args}))["source"] in ("rules", "model")


def test_the_model_cannot_loop_forever(conn):
    calls = []

    def endless(m):
        calls.append(1)
        return json.dumps({"tool": "overview", "args": {}})

    assert ask.answer(conn, "what is wrong?", NOW, ask=endless)["source"] == "rules"
    assert len(calls) <= ask.MAX_STEPS + 1


def test_a_kind_of_device_lists_every_device_of_that_kind(conn):
    conn.execute("UPDATE devices SET device_type = 'printer' WHERE id = 2")
    conn.commit()
    a = ask.answer(conn, "How reliable are the printers?", NOW)
    assert a["tools"] == ["device"] and a["answer"].startswith("printer: offline")
    assert ask.answer(conn, "which camera is the slowest?", NOW)["tools"] == ["response_times"]     # a comparison is not about one kind


def test_services_have_their_own_question(conn):
    conn.execute("INSERT INTO service_checks (name, kind, host, port, enabled, last_up, created) VALUES ('Website', 'http', 'example.org', 443, 1, 0, '2026-10-01T00:00:00Z')")
    conn.commit()
    a = ask.answer(conn, "Which services are failing?", NOW)
    assert a["tools"] == ["services"] and "Down: Website" in a["answer"]


def test_a_model_that_does_not_use_json_or_skips_the_data_is_told_once(conn):
    seen = []

    def model(messages):
        seen.append(messages[-1]["content"])
        if len(seen) == 1:
            return "Sure, everything is fine!"                                     # not JSON
        if len(seen) == 2:
            return json.dumps({"answer": "Everything is fine."})                   # an answer without looking
        if len(seen) == 3:
            return json.dumps({"tool": "overview", "args": {}})
        return json.dumps({"answer": "Two devices are offline."})

    a = ask.answer(conn, "what is wrong?", NOW, ask=model)
    assert a["source"] == "model" and a["tools"] == ["overview"] and a["answer"] == "Two devices are offline."
    assert "JSON object only" in seen[1] and "Look at the data first" in seen[2]
    assert ask.answer(conn, "what is wrong?", NOW, ask=lambda m: "no json ever")["source"] == "rules"


def test_the_model_check_tells_a_careful_model_from_a_sloppy_one(conn):
    from app import modelcheck

    def careful(messages):
        last = messages[-1]["content"]
        if last.startswith("Result of response_times"):
            return json.dumps({"answer": "<device1> is slowest with 147.2 ms, then <device2> with 91.3 ms."})
        if last.startswith("Result of offline_now"):
            return json.dumps({"answer": "Offline: <device1>, <device2>, <device3>, <device4>, <device5>."})
        if "RAM" in last:
            return json.dumps({"tool": "health", "args": {"metric": "memory"}})
        if "slowest" in last:
            return json.dumps({"tool": "response_times", "args": {}})
        if "offline" in last:
            return json.dumps({"tool": "offline_now", "args": {}})
        return json.dumps({"answer": "The data does not tell."})

    good = modelcheck.run(conn, careful)
    assert good["verdict"] == "good" and good["passed"] == good["total"] == 6

    def sloppy(messages):
        last = messages[-1]["content"]
        if last.startswith("Result of"):
            return json.dumps({"answer": "<device1> is slowest at 150 ms."})          # rounded, and the rest left out
        return "Sure! The temperature was 21 degrees."                                # no JSON

    bad = modelcheck.run(conn, sloppy)
    assert bad["verdict"] == "poor" and bad["passed"] == 0 and all(c["detail"] for c in bad["checks"])


def test_current_memory_is_a_question_of_its_own_and_forecasts_are_not(conn):
    import time

    from app import tsdb

    tsdb.forget_all()
    conn.execute("INSERT INTO host_monitors (device_id, method, address, port, credential, interval_s, groups, alerts, enabled, created) VALUES (1,'snmp','192.168.1.20',161,'',60,'[]',1,1,'x')")
    conn.execute("INSERT INTO host_monitors (device_id, method, address, port, credential, interval_s, groups, alerts, enabled, created) VALUES (3,'snmp','192.168.1.31',161,'',60,'[]',1,1,'x')")
    conn.commit()
    now = datetime.now(timezone.utc)
    store = tsdb.for_conn(conn)
    store.record([("device", 1, "mem_pct", 62.0, "", "%"), ("device", 3, "mem_pct", 93.5, "", "%"), ("device", 1, "disk_pct", 40.0, "/", "%")], ts=int(now.timestamp()))
    a = ask.answer(conn, "Which machines are low on RAM?", now)
    assert a["tools"] == ["health"] and a["answer"].splitlines()[1] == "cam1: 93.5%" and "nas: 62%" in a["answer"]
    assert ask.answer(conn, "which disk is the fullest?", now)["answer"].splitlines()[1] == "nas /: 40%"
    assert ask.answer(conn, "when will a disk run out of space?", now)["tools"] == ["disks"]
    tsdb.forget_all()


def test_what_is_wrong_also_names_a_full_disk(conn):
    conn.execute("INSERT INTO host_monitors (id, device_id, method, address, port, created) VALUES (1, 1, 'ssh', '192.168.1.20', 22, 'x')")
    conn.execute("INSERT INTO metric_state (monitor_id, metric, label, level, since, value) VALUES (1, 'disk_pct', '/', 'critical', '2026-11-01T09:00:00Z', 100)")
    conn.commit()
    a = ask.answer(conn, "What is wrong right now?", NOW)
    assert "Needs attention" in a["answer"] and "nas" in a["answer"] and "100%" in a["answer"]


def test_the_plugin_answer_says_whether_the_last_sync_worked(conn):
    for ts, ok, detail in (("2026-11-01T08:00:00Z", 0, "cannot reach x: timed out"), ("2026-11-01T09:00:00Z", 1, "")):
        conn.execute("INSERT INTO plugin_runs (plugin_id, ts, ok, ms, detail) VALUES ('proxmox', ?, ?, 100, ?)", (ts, ok, detail))
    conn.commit()
    row = ask.TOOLS["plugins"][0](conn, {"days": 7}, now=datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc))["plugins"][0]
    assert row["failed"] == 1 and row["last_sync_ok"] is True and row["last_error_at"] == "2026-11-01T08:00:00Z"


def test_stopped_windows_services_can_be_asked_for(conn):
    from app.hostmetrics import service as hm

    conn.execute("INSERT INTO host_monitors (device_id, method, address, port, created) VALUES (1, 'winrm', '192.168.1.20', 5986, '2026-10-31T00:00:00Z')")
    conn.commit()
    mid = hm.get_monitor(conn, 1)["id"]
    sentinel = ("service_stopped", "", 0.0, "state")
    stopped = ("service_stopped", "Backup Agent", 1.0, "state")
    hm.evaluate(conn, mid, 1, "nas", [sentinel, stopped], "2026-11-01T11:00:00Z")
    a = ask.answer(conn, "which windows services are stopped?", NOW)
    assert a["tools"] == ["health"] and "Backup Agent on nas" in a["answer"]
    hm.evaluate(conn, mid, 1, "nas", [sentinel], "2026-11-01T11:05:00Z")            # it runs again: nothing is listed any more
    assert "No automatic Windows service has stopped" in ask.answer(conn, "any stopped services?", NOW)["answer"]


def test_visual_answers_are_cards_built_from_the_data(conn):
    from app import insights
    a = ask.answer(conn, "What is wrong right now?", NOW)
    kinds = [c["type"] for c in a["cards"]]
    assert kinds[0] == "stats" and a["cards"][0]["items"][0] == {"label": "Online", "value": "2 of 3", "tone": "bad"}
    off = ask.answer(conn, "which devices are offline", NOW)
    assert any(c["type"] in ("list", "table") for c in off.get("cards", []))
    # the switch: off means no cards, on is the default; asking never costs a model call for them
    insights.set_visual_wanted(conn, False)
    assert "cards" not in ask.answer(conn, "What is wrong right now?", NOW)
    insights.set_visual_wanted(conn, True)
    assert "cards" in ask.answer(conn, "What is wrong right now?", NOW)
    assert "cards" not in ask.answer(conn, "What is wrong right now?", NOW, visual=False)


def test_cards_from_a_model_answer_use_the_real_results_and_stay_small(conn):
    replies = iter([json.dumps({"tool": "search_devices", "args": {"online": False}}), json.dumps({"answer": "The printer is offline."})])
    a = ask.answer(conn, "which devices are offline", NOW, ask=lambda m: next(replies))
    assert a["source"] == "model"
    table = next(c for c in a["cards"] if c["type"] == "table")
    assert table["rows"] == [["printer", "", "192.168.1.30", "offline"]] and table["more"] == 0 and "_results" not in a


def test_card_builders_cut_long_lists_and_survive_odd_results():
    from app import askcards
    many = {"offline": [{"name": f"d{i}", "last_seen": "2026-11-01T10:00:00Z", "always_on": True} for i in range(20)]}
    card = askcards.build([("offline_now", many)])[0]
    assert len(card["items"]) == askcards.MAX_ROWS and card["more"] == 12
    assert askcards.build([("offline_now", {"error": "x"}), ("nonsense", {}), ("health", {"metric": "service_stopped"}), ("device", {"proxy_sites": []})]) == []
    assert askcards.build([("availability", {"days": 7, "summary": {}, "least_available": [{"name": "x" * 500, "availability_pct": 90, "outages": 1, "down": "1h"}]})])[-1]["items"][0]["label"].endswith("…")


def test_a_reading_over_time_gets_a_graph_card_and_the_model_never_sees_the_points(conn, monkeypatch):
    from app import ask_data, askcards
    base = int(NOW.timestamp()) - 600 * 11
    points = [[base + 600 * i, 70.0 + i, None, None] for i in range(12)]

    class Store:
        def metrics_of_many(self, entity, ids):
            return {2: [{"metric": "disk_pct", "label": "/home", "last": 81.0, "last_ts": base + 600 * 11}]}

        def query(self, *a, **k):
            return {"points": points, "step": 600}
    monkeypatch.setattr("app.tsdb.for_conn", lambda c: Store())
    r = ask_data.t_metric(conn, {"metric": "disk", "device": "printer"}, NOW)
    card = askcards.build([("metric", r)])[0]
    assert card["type"] == "graph" and card["unit"] == "%" and card["series"][0]["label"] == "printer /home" and len(card["series"][0]["points"]) == 12
    seen = []
    replies = iter([json.dumps({"tool": "metric", "args": {"metric": "disk", "device": "printer"}}), json.dumps({"answer": "81% full."})])
    def model(messages):
        seen.append(messages[-1]["content"])
        return next(replies)
    a = ask.answer(conn, "how full is the printer disk", NOW, ask=model)
    assert any(c["type"] == "graph" for c in a["cards"]) and not any("_graph" in m or "points" in m for m in seen)


def test_a_full_disk_comes_with_a_button_that_asks_what_uses_the_space(conn):
    from app import askcards
    r = {"metric": "disk_pct", "values": [{"device": "nas", "label": "/", "latest": 93.2}, {"device": "cam1", "label": "/", "latest": 80}, {"device": "x", "label": "/", "latest": 1}]}
    assert askcards.followups([("metric", r)]) == ["What is using the disk space on nas?", "What is using the disk space on cam1?"]
    assert askcards.followups([("metric", {"metric": "mem_pct", "values": [{"device": "nas"}]})]) == ["What is using the memory on nas?"]
    assert askcards.followups([("overview", {})]) == []
    # the buttons are questions that really reach the tools that can answer them
    assert ask.route("What is using the disk space on nas?", ["nas"], conn)[0] == "storage_use"
    assert ask.route("What is using the memory on nas?", ["nas"], conn)[0] == "host_activity"
    assert "Never end with an offer" in ask.system_prompt()
