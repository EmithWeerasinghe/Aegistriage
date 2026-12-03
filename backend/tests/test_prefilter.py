"""Tests for the deterministic pre-filter gate and 15-minute host context enricher."""

from datetime import datetime, timedelta, timezone


def test_drops_low_severity_without_llm(client):
    resp = client.post(
        "/api/alerts",
        json={
            "host_id": "wks-01",
            "rule_id": "5501",
            "rule_level": 3,
            "rule_description": "Low severity informational event",
            "process_name": "systemd",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["disposition"] == "DROPPED_LOW_SEVERITY"
    assert data["llm_invoked"] is False
    assert data["alert"]["status"] == "DROPPED"
    assert data["alert"]["triage_result"] is None


def test_deduplicates_within_five_minute_window(client):
    now = datetime.now(timezone.utc)
    base_alert = {
        "timestamp": now.isoformat(),
        "host_id": "web-stage-03",
        "rule_id": "5715",
        "rule_level": 6,
        "rule_description": "SSH automated script execution",
        "process_name": "ansible-playbook",
        "command_line": "/opt/ci/ansible-playbook deploy.yml",
        "user": "svc-ci",
        "src_ip": "10.50.0.14",
    }

    r1 = client.post("/api/alerts", json=base_alert)
    assert r1.status_code == 201
    assert r1.json()["disposition"] == "ESCALATED"
    assert r1.json()["llm_invoked"] is True
    parent_id = r1.json()["alert"]["id"]

    # Repeat 90 seconds later -> must deduplicate without invoking LLM
    dup_alert = dict(base_alert)
    dup_alert["timestamp"] = (now + timedelta(seconds=90)).isoformat()
    r2 = client.post("/api/alerts", json=dup_alert)
    assert r2.status_code == 201
    assert r2.json()["disposition"] == "DEDUPLICATED"
    assert r2.json()["llm_invoked"] is False
    assert r2.json()["alert"]["id"] == parent_id
    assert r2.json()["alert"]["occurrence_count"] == 2

    # Repeat 6 minutes later (> 300s window) -> must escalate again
    later_alert = dict(base_alert)
    later_alert["timestamp"] = (now + timedelta(minutes=6)).isoformat()
    r3 = client.post("/api/alerts", json=later_alert)
    assert r3.status_code == 201
    assert r3.json()["disposition"] == "ESCALATED"
    assert r3.json()["llm_invoked"] is True
    assert r3.json()["alert"]["id"] != parent_id


def test_attaches_rolling_15min_host_context(client):
    now = datetime.now(timezone.utc)
    # Older than 15m (should be excluded from snapshot)
    client.post(
        "/api/telemetry",
        json={
            "host_id": "wks-fin-99",
            "event_type": "process_create",
            "timestamp": (now - timedelta(minutes=25)).isoformat(),
            "process_name": "old-proc.exe",
            "pid": 100,
        },
    )
    # Inside 15m window (should be included)
    client.post(
        "/api/telemetry",
        json={
            "host_id": "wks-fin-99",
            "event_type": "process_create",
            "timestamp": (now - timedelta(minutes=4)).isoformat(),
            "process_name": "WINWORD.EXE",
            "parent_process": "OUTLOOK.EXE",
            "pid": 4420,
            "ppid": 3100,
        },
    )
    client.post(
        "/api/telemetry",
        json={
            "host_id": "wks-fin-99",
            "event_type": "network_connect",
            "timestamp": (now - timedelta(minutes=1)).isoformat(),
            "process_name": "powershell.exe",
            "dst_ip": "185.220.101.45",
            "dst_port": 443,
        },
    )

    resp = client.post(
        "/api/alerts",
        json={
            "timestamp": now.isoformat(),
            "host_id": "wks-fin-99",
            "rule_id": "92031",
            "rule_level": 12,
            "rule_description": "Encoded PowerShell Execution",
            "process_name": "powershell.exe",
            "parent_process": "WINWORD.EXE",
            "pid": 6120,
            "ppid": 4420,
            "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
        },
    )
    assert resp.status_code == 201
    ctx = resp.json()["alert"]["context_snapshot"]
    assert ctx["window_minutes"] == 15
    proc_names = [p["process_name"] for p in ctx["process_tree"]]
    assert "WINWORD.EXE" in proc_names
    assert "old-proc.exe" not in proc_names
    assert len(ctx["outbound_connections"]) >= 1
