"""Ground-truth benchmark harness evaluating AegisTriage against 20 labeled scenarios."""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings  # noqa: E402
from app.database import Base  # noqa: E402
from app.schemas import TelemetryIngestRequest  # noqa: E402
from app.services.enricher import build_host_context, record_telemetry_event  # noqa: E402
from app.services.triage_engine import run_triage  # noqa: E402


def run_benchmark(mode: str = "mock") -> dict[str, Any]:
    """Run all 20 labeled scenarios and return confusion matrix & timing metrics."""
    scenarios_path = Path(__file__).resolve().parent / "scenarios.json"
    scenarios = json.loads(scenarios_path.read_text(encoding="utf-8"))

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    settings = Settings(triage_mode=mode)
    now = datetime.now(timezone.utc)

    tp = fp = tn = fn = 0
    latencies: list[float] = []
    tokens_list: list[int] = []
    rows: list[dict[str, Any]] = []

    with Session() as db:
        for sc in scenarios:
            host_id = sc["alert"]["host_id"]
            for ev in sc.get("host_telemetry", []):
                ev_time = now - timedelta(minutes=ev.get("minutes_ago", 1))
                record_telemetry_event(
                    db,
                    TelemetryIngestRequest(
                        host_id=host_id,
                        event_type=ev["event_type"],
                        timestamp=ev_time,
                        process_name=ev.get("process_name"),
                        pid=ev.get("pid"),
                        ppid=ev.get("ppid"),
                        parent_process=ev.get("parent_process"),
                        command_line=ev.get("command_line"),
                        user=ev.get("user"),
                        src_ip=ev.get("src_ip"),
                        dst_ip=ev.get("dst_ip"),
                        dst_port=ev.get("dst_port"),
                        details=ev.get("details", {}),
                    ),
                )
            db.commit()

            ctx = build_host_context(db, host_id=host_id, reference_time=now, window_minutes=15)
            alert_payload = dict(sc["alert"])
            alert_payload["timestamp"] = now.isoformat()

            result = run_triage(alert_payload, ctx, settings)
            analysis = result["analysis"]
            predicted_attack = analysis.verdict == "TRUE_POSITIVE"
            expected_attack = bool(sc["expected_is_attack"])

            if predicted_attack and expected_attack:
                tp += 1
                outcome = "TP"
            elif predicted_attack and not expected_attack:
                fp += 1
                outcome = "FP"
            elif not predicted_attack and not expected_attack:
                tn += 1
                outcome = "TN"
            else:
                fn += 1
                outcome = "FN"

            latencies.append(result["latency_ms"])
            tokens_list.append(result["total_tokens"])
            rows.append(
                {
                    "scenario_id": sc["scenario_id"],
                    "title": sc["title"],
                    "expected": sc["category"],
                    "predicted": analysis.verdict,
                    "confidence": analysis.confidence,
                    "outcome": outcome,
                    "latency_ms": result["latency_ms"],
                    "tokens": result["total_tokens"],
                }
            )

    total = len(scenarios)
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fnr = (fn / (tp + fn)) if (tp + fn) > 0 else 0.0
    accuracy = ((tp + tn) / total) if total > 0 else 0.0
    mean_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    mean_tokens = round(sum(tokens_list) / len(tokens_list), 1) if tokens_list else 0.0

    return {
        "mode": mode,
        "total_scenarios": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision_pct": round(precision * 100.0, 2),
        "recall_pct": round(recall * 100.0, 2),
        "f1_pct": round(f1 * 100.0, 2),
        "fnr_pct": round(fnr * 100.0, 2),
        "accuracy_pct": round(accuracy * 100.0, 2),
        "mean_latency_ms": mean_latency_ms,
        "mean_tokens": mean_tokens,
        "rows": rows,
    }


def write_benchmarks_md(report: dict[str, Any], output_path: Path) -> None:
    """Write reproducible evaluation metrics and per-scenario table to BENCHMARKS.md."""
    lines = [
        "# AegisTriage — Ground-Truth Benchmark Report",
        "",
        f"- **Evaluation Mode:** `{report['mode']}`",
        f"- **Scenarios Evaluated:** `{report['total_scenarios']}` (10 true attack chains, 10 tricky administrative false positives)",
        f"- **Generated (UTC):** `{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Precision** | {report['precision_pct']}% |",
        f"| **Recall** | {report['recall_pct']}% |",
        f"| **F1-Score** | {report['f1_pct']}% |",
        f"| **False-Negative Rate (FNR)** | {report['fnr_pct']}% |",
        f"| **Accuracy** | {report['accuracy_pct']}% |",
        f"| **Mean Triage Latency** | {report['mean_latency_ms']} ms |",
        f"| **Mean Token Estimate** | {report['mean_tokens']} tokens |",
        f"| **Confusion Matrix** | TP={report['tp']}, TN={report['tn']}, FP={report['fp']}, FN={report['fn']} |",
        "",
        "## Per-Scenario Results",
        "",
        "| Scenario ID | Title | Expected | AI Verdict | Confidence | Outcome | Latency (ms) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| `{r['scenario_id']}` | {r['title']} | `{r['expected']}` | "
            f"`{r['predicted']}` | {r['confidence']:.2f} | **{r['outcome']}** | {r['latency_ms']:.2f} |"
        )
    lines.append("")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AegisTriage 20-scenario benchmark suite.")
    parser.add_argument("--mode", choices=["mock", "gemini", "ollama"], default="mock")
    parser.add_argument("--output", default=str(REPO_ROOT / "BENCHMARKS.md"))
    args = parser.parse_args()

    report = run_benchmark(mode=args.mode)
    write_benchmarks_md(report, Path(args.output))
    print(
        f"[benchmark] Mode={report['mode']} | Precision={report['precision_pct']}% | "
        f"Recall={report['recall_pct']}% | F1={report['f1_pct']}% | "
        f"FNR={report['fnr_pct']}% | MeanLatency={report['mean_latency_ms']}ms"
    )
    print(f"[benchmark] Wrote report to {args.output}")


if __name__ == "__main__":
    main()
