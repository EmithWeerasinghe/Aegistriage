"""Automated Wazuh local_rules.xml & Sigma rule-tuning engine with TP regression testing."""

import difflib
import uuid
from xml.sax.saxutils import escape

import yaml
from fastapi import HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.models import Alert, RulePatch, TruePositiveSample
from app.services.audit import append_audit_log


BASE_LOCAL_RULES_XML = """<group name="local,aegistriage,tuning,">
  <!-- Managed by AegisTriage Rule-Tuning Workbench -->
</group>
"""


def _extract_safe_match_criteria(alert: Alert) -> dict[str, str]:
    """Extract tightly scoped benign predicates from a false-positive alert."""
    raw = alert.raw_payload or {}
    criteria: dict[str, str] = {}
    if raw.get("process_name"):
        criteria["process_name"] = str(raw["process_name"])
    if raw.get("parent_process"):
        criteria["parent_process"] = str(raw["parent_process"])
    if raw.get("command_line"):
        criteria["command_line"] = str(raw["command_line"])
    if raw.get("user"):
        criteria["user"] = str(raw["user"])
    if raw.get("src_ip"):
        criteria["src_ip"] = str(raw["src_ip"])
    return criteria


def _build_wazuh_rule_block(
    *,
    new_rule_id: int,
    parent_rule_id: str,
    alert: Alert,
    criteria: dict[str, str],
    justification: str,
) -> str:
    """Build a Wazuh local_rules.xml suppression block (level=0) using ID 100001+."""
    lines = [
        f'  <rule id="{new_rule_id}" level="0">',
        f"    <if_sid>{escape(str(parent_rule_id))}</if_sid>",
    ]
    if "process_name" in criteria:
        lines.append(f"    <field name=\"process_name\">{escape(criteria['process_name'])}</field>")
    if "parent_process" in criteria:
        lines.append(f"    <field name=\"parent_process\">{escape(criteria['parent_process'])}</field>")
    if "user" in criteria:
        lines.append(f"    <field name=\"user\">{escape(criteria['user'])}</field>")
    if "src_ip" in criteria:
        lines.append(f"    <field name=\"src_ip\">{escape(criteria['src_ip'])}</field>")
    if "command_line" in criteria:
        lines.append(f"    <match>{escape(criteria['command_line'])}</match>")
    desc = f"AegisTriage FP suppression for {alert.rule_description}: {justification}"
    lines.append(f"    <description>{escape(desc[:180])}</description>")
    lines.append("  </rule>")
    return "\n".join(lines)


def _build_sigma_filter_yaml(
    *,
    new_rule_id: int,
    parent_rule_id: str,
    alert: Alert,
    criteria: dict[str, str],
    justification: str,
) -> str:
    """Build a corresponding Sigma detection + filter YAML block."""
    filter_block: dict[str, str] = {}
    if "process_name" in criteria:
        filter_block["Image|endswith"] = criteria["process_name"]
    if "parent_process" in criteria:
        filter_block["ParentImage|endswith"] = criteria["parent_process"]
    if "command_line" in criteria:
        filter_block["CommandLine"] = criteria["command_line"]
    if "user" in criteria:
        filter_block["User"] = criteria["user"]
    if "src_ip" in criteria:
        filter_block["SourceIp"] = criteria["src_ip"]

    doc = {
        "title": f"Tuned Detection - {alert.rule_description} (AegisTriage #{new_rule_id})",
        "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"aegistriage-rule-{new_rule_id}")),
        "status": "experimental",
        "description": f"Suppresses verified false positive on rule {parent_rule_id}. {justification}",
        "logsource": {"category": "process_creation", "product": alert.source},
        "detection": {
            "selection": {"RuleId": str(parent_rule_id)},
            f"filter_fp_{new_rule_id}": filter_block or {"HostId": alert.host_id},
            "condition": f"selection and not filter_fp_{new_rule_id}",
        },
        "falsepositives": [justification],
        "level": "medium",
    }
    return yaml.safe_dump(doc, sort_keys=False)


def _does_exception_match_sample(
    parent_rule_id: str,
    criteria: dict[str, str],
    sample_payload: dict,
) -> bool:
    """Return True if the proposed suppression rule would accidentally silence a TP sample."""
    if not criteria:
        # An un-scoped rule (matching only if_sid) would silence every alert on that rule!
        return str(sample_payload.get("rule_id")) == str(parent_rule_id)

    if str(sample_payload.get("rule_id")) != str(parent_rule_id):
        return False

    for key, expected_val in criteria.items():
        actual_val = str(sample_payload.get(key) or "").strip().lower()
        if actual_val != expected_val.strip().lower():
            return False
    return True


def _render_local_rules_xml(blocks: list[str]) -> str:
    if not blocks:
        return BASE_LOCAL_RULES_XML
    joined = "\n".join(blocks)
    return (
        '<group name="local,aegistriage,tuning,">\n'
        "  <!-- Managed by AegisTriage Rule-Tuning Workbench -->\n"
        f"{joined}\n"
        "</group>\n"
    )


def generate_rule_patch(
    db: Session,
    *,
    alert_id: int,
    analyst: str,
    justification: str,
) -> RulePatch:
    """Mark alert as FALSE_POSITIVE, synthesize Wazuh XML + Sigma filter, and run TP regression."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found.",
        )

    latest_patch = db.scalar(select(RulePatch).order_by(desc(RulePatch.wazuh_rule_id)).limit(1))
    next_rule_id = (latest_patch.wazuh_rule_id + 1) if latest_patch else 100001

    existing_patches = db.scalars(select(RulePatch).order_by(RulePatch.wazuh_rule_id.asc())).all()
    prev_xml = _render_local_rules_xml([p.wazuh_xml for p in existing_patches])

    criteria = _extract_safe_match_criteria(alert)
    new_rule_block = _build_wazuh_rule_block(
        new_rule_id=next_rule_id,
        parent_rule_id=alert.rule_id,
        alert=alert,
        criteria=criteria,
        justification=justification,
    )
    sigma_yaml = _build_sigma_filter_yaml(
        new_rule_id=next_rule_id,
        parent_rule_id=alert.rule_id,
        alert=alert,
        criteria=criteria,
        justification=justification,
    )

    updated_xml = _render_local_rules_xml([p.wazuh_xml for p in existing_patches] + [new_rule_block])
    unified_diff = "".join(
        difflib.unified_diff(
            prev_xml.splitlines(keepends=True),
            updated_xml.splitlines(keepends=True),
            fromfile="a/wazuh/local_rules.xml",
            tofile="b/wazuh/local_rules.xml",
            n=3,
        )
    )

    # Run regression against all stored TRUE_POSITIVE samples
    tp_samples = db.scalars(select(TruePositiveSample)).all()
    blocked_tp_ids: list[str] = []
    for sample in tp_samples:
        if _does_exception_match_sample(alert.rule_id, criteria, sample.alert_payload):
            blocked_tp_ids.append(sample.scenario_id)

    regression_passed = len(blocked_tp_ids) == 0

    alert.analyst_verdict = "FALSE_POSITIVE"
    alert.status = "TUNED_FP"

    patch = RulePatch(
        alert_id=alert.id,
        wazuh_rule_id=next_rule_id,
        parent_rule_id=alert.rule_id,
        wazuh_xml=new_rule_block,
        sigma_yaml=sigma_yaml,
        unified_diff=unified_diff,
        regression_passed=regression_passed,
        tested_tp_count=len(tp_samples),
        blocked_tp_ids=blocked_tp_ids,
        created_by=analyst,
    )
    db.add(patch)
    db.flush()

    append_audit_log(
        db,
        event_type="RULE_PATCH_GENERATED",
        actor=analyst,
        entity_type="rule_patch",
        entity_id=str(patch.id),
        payload={
            "alert_id": alert.id,
            "wazuh_rule_id": next_rule_id,
            "parent_rule_id": alert.rule_id,
            "regression_passed": regression_passed,
            "tested_tp_count": len(tp_samples),
            "blocked_tp_ids": blocked_tp_ids,
        },
    )
    db.commit()
    db.refresh(patch)
    return patch
