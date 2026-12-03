"""Tests for strict HITL containment safety boundary and immutable audit log."""

from app.services.audit import verify_audit_chain


def test_hitl_stages_actions_pending_and_requires_explicit_approval(client, db_session):
    resp = client.post(
        "/api/alerts",
        json={
            "host_id": "dc-core-01",
            "rule_id": "92204",
            "rule_level": 14,
            "rule_description": "LSASS Memory Dump via comsvcs.dll",
            "process_name": "rundll32.exe",
            "parent_process": "cmd.exe",
            "pid": 8832,
            "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Users\\Public\\lsass.dmp full",
            "user": "CORP\\svc-deploy",
        },
    )
    assert resp.status_code == 201
    alert = resp.json()["alert"]
    assert alert["triage_result"]["verdict"] == "TRUE_POSITIVE"
    assert alert["status"] == "TRIAGED"

    # Containment actions MUST be staged as PENDING, never auto-executed
    actions = alert["approval_items"]
    assert len(actions) >= 1
    assert all(a["status"] == "PENDING" for a in actions)

    action_id = actions[0]["id"]

    # Explicit analyst approval executes the action and updates audit chain
    approve_resp = client.post(
        f"/api/actions/{action_id}/approve",
        json={"analyst": "alice.secops", "note": "Confirmed unauthorized LSASS dump."},
    )
    assert approve_resp.status_code == 200
    approved = approve_resp.json()
    assert approved["status"] == "EXECUTED"
    assert approved["decided_by"] == "alice.secops"
    assert "[HITL-VERIFIED]" in approved["execution_result"]

    # Re-approving finalized action must fail with 409 Conflict
    re_approve = client.post(f"/api/actions/{action_id}/approve", json={"analyst": "bob"})
    assert re_approve.status_code == 409

    # Rejecting a second pending action records REJECTED without execution
    if len(actions) > 1:
        rej_resp = client.post(
            f"/api/actions/{actions[1]['id']}/reject",
            json={"analyst": "alice.secops", "note": "Host already isolated."},
        )
        assert rej_resp.status_code == 200
        assert rej_resp.json()["status"] == "REJECTED"

    # Verify immutable hash-chained audit trail
    audit_resp = client.get("/api/audit")
    assert audit_resp.status_code == 200
    assert audit_resp.json()["chain_valid"] is True
    assert verify_audit_chain(db_session) is True
