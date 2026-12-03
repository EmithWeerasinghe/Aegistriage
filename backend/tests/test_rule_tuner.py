"""Tests for Wazuh local_rules.xml + Sigma rule generation and TP regression checking."""

import yaml

from app.models import TruePositiveSample


def test_false_positive_tuning_generates_wazuh_sigma_diff_and_passes_regression(client):
    # Ingest a benign admin PowerShell FP sharing rule_id 92031? Let's use 92045 (SCCM)
    ingest_resp = client.post(
        "/api/alerts",
        json={
            "host_id": "wks-ops-011",
            "source": "sysmon",
            "rule_id": "92045",
            "rule_level": 7,
            "rule_description": "PowerShell ExecutionPolicy Bypass Detected",
            "process_name": "powershell.exe",
            "parent_process": "CcmExec.exe",
            "command_line": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Program Files\\IT-Ops\\patch-audit.ps1",
            "user": "NT AUTHORITY\\SYSTEM",
        },
    )
    assert ingest_resp.status_code == 201
    alert_id = ingest_resp.json()["alert"]["id"]

    tune_resp = client.post(
        f"/api/alerts/{alert_id}/tune",
        json={
            "analyst": "principal-det-eng",
            "justification": "SCCM signed IT-Ops patch audit script",
        },
    )
    assert tune_resp.status_code == 200
    patch = tune_resp.json()

    assert patch["wazuh_rule_id"] == 100001
    assert patch["parent_rule_id"] == "92045"
    assert '<rule id="100001" level="0">' in patch["wazuh_xml"]
    assert "<if_sid>92045</if_sid>" in patch["wazuh_xml"]
    assert "+  <rule id=\"100001\" level=\"0\">" in patch["unified_diff"]

    sigma_doc = yaml.safe_load(patch["sigma_yaml"])
    assert sigma_doc["detection"]["condition"] == "selection and not filter_fp_100001"

    assert patch["regression_passed"] is True
    assert patch["tested_tp_count"] >= 6
    assert patch["blocked_tp_ids"] == []


def test_regression_detects_overly_broad_rule_that_blinds_tp_sample(client, db_session):
    # Add an alert with no process/command fields on rule_id 92031 (which matches a TP corpus rule_id!)
    ingest_resp = client.post(
        "/api/alerts",
        json={
            "host_id": "wks-test-broad",
            "source": "sysmon",
            "rule_id": "92031",
            "rule_level": 6,
            "rule_description": "Generic rule 92031 trigger without scoping fields",
        },
    )
    alert_id = ingest_resp.json()["alert"]["id"]

    # Confirm TP corpus has rule_id 92031
    tp_exists = (
        db_session.query(TruePositiveSample)
        .filter(TruePositiveSample.scenario_id == "tp-corpus-ps-encoded-cradle")
        .first()
    )
    assert tp_exists is not None

    tune_resp = client.post(
        f"/api/alerts/{alert_id}/tune",
        json={"analyst": "det-eng", "justification": "Unscoped rule test"},
    )
    assert tune_resp.status_code == 200
    patch = tune_resp.json()
    assert patch["regression_passed"] is False
    assert "tp-corpus-ps-encoded-cradle" in patch["blocked_tp_ids"]
