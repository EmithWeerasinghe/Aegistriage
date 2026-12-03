import { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  FileCode2,
  FileDiff,
  Globe,
  Lock,
  ShieldAlert,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import type { AlertDetail, RulePatch, VerdictType } from "../types";

interface InvestigationDrawerProps {
  alert: AlertDetail | null;
  busy: boolean;
  onClose: () => void;
  onApproveAction: (actionId: number) => void;
  onRejectAction: (actionId: number) => void;
  onTuneFalsePositive: (alertId: number, justification: string) => void;
  onSetVerdict: (alertId: number, verdict: VerdictType) => void;
  onOpenRuleModal: (patch: RulePatch) => void;
}

export function InvestigationDrawer({
  alert,
  busy,
  onClose,
  onApproveAction,
  onRejectAction,
  onTuneFalsePositive,
  onSetVerdict,
  onOpenRuleModal,
}: InvestigationDrawerProps) {
  const [showRawJson, setShowRawJson] = useState(false);
  const [justification, setJustification] = useState(
    "Verified authorized administrative/CI automation via 15m host context."
  );

  if (!alert) return null;

  const triage = alert.triage_result;
  const ctx = alert.context_snapshot;

  return (
    <aside
      className="fixed inset-y-0 right-0 z-40 w-full max-w-2xl bg-white/95 backdrop-blur-2xl border-l border-black/[0.08] shadow-[-16px_0_48px_rgba(0,0,0,0.12)] flex flex-col"
      aria-label="Alert Investigation Drawer"
    >
      {/* Header */}
      <div className="px-7 py-5 border-b border-black/[0.06] flex items-start justify-between gap-4 bg-[#fbfbfd]/90">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-[#0071e3]/10 text-[#0071e3]">
              Rule #{alert.rule_id} · L{alert.rule_level}
            </span>
            <span className="font-mono text-xs text-[#6e6e73]">{alert.host_id}</span>
            {alert.occurrence_count > 1 && (
              <span className="text-[11px] font-mono font-medium px-2.5 py-0.5 rounded-full bg-amber-50 text-amber-700 border border-amber-200">
                {alert.occurrence_count} occurrences merged
              </span>
            )}
          </div>
          <h2 className="text-lg font-semibold tracking-tight text-[#1d1d1f] truncate">
            {alert.rule_description}
          </h2>
        </div>
        <button
          onClick={onClose}
          aria-label="Close Investigation Drawer"
          className="h-8 w-8 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] text-[#6e6e73] hover:text-[#1d1d1f] flex items-center justify-center transition shrink-0"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Scrollable Investigation Body */}
      <div className="flex-1 overflow-y-auto p-7 space-y-5 bg-[#fbfbfd]">
        {/* AI Triage Verdict & Reasoning */}
        {triage ? (
          <section className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_2px_16px_rgba(0,0,0,0.03)] p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span
                  className={`px-3 py-1 rounded-full font-mono text-xs font-semibold border ${
                    triage.verdict === "TRUE_POSITIVE"
                      ? "bg-rose-50 text-rose-700 border-rose-200"
                      : triage.verdict === "BENIGN_TRUE_POSITIVE"
                      ? "bg-amber-50 text-amber-700 border-amber-200"
                      : "bg-emerald-50 text-emerald-700 border-emerald-200"
                  }`}
                >
                  {triage.verdict}
                </span>
                <span className="text-xs font-mono font-medium text-[#1d1d1f] tabular-nums">
                  Confidence {(triage.confidence * 100).toFixed(0)}%
                </span>
              </div>
              <span className="text-[11px] font-mono text-[#86868b]">
                {triage.model_name} · {triage.total_tokens} tok · {triage.latency_ms.toFixed(1)} ms
              </span>
            </div>

            <p className="text-[13px] text-[#1d1d1f] leading-relaxed">{triage.reasoning}</p>

            {/* MITRE ATT&CK Techniques */}
            {triage.mitre_techniques.length > 0 && (
              <div className="pt-3 border-t border-black/[0.05]">
                <div className="text-[11px] uppercase tracking-[0.06em] text-[#86868b] font-semibold mb-2">
                  MITRE ATT&amp;CK Mapping
                </div>
                <div className="flex flex-wrap gap-2">
                  {triage.mitre_techniques.map((tech) => (
                    <span
                      key={tech.id}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[#f5f5f7] border border-black/[0.05] text-[11px] font-mono text-[#1d1d1f]"
                    >
                      <span className="font-bold text-[#0071e3]">{tech.id}</span>
                      <span>{tech.name}</span>
                      <span className="text-[#86868b]">({tech.tactic})</span>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </section>
        ) : (
          <section className="rounded-3xl bg-white border border-black/[0.05] p-5 text-xs text-[#6e6e73]">
            Dropped by deterministic pre-filter ({alert.prefilter_status}). LLM triage skipped to
            save tokens.
          </section>
        )}

        {/* Analyst Decision & Rule Tuning Actions */}
        <section className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_2px_16px_rgba(0,0,0,0.03)] p-5 space-y-3.5">
          <div className="flex items-center justify-between">
            <h3 className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#86868b]">
              Analyst Verdict &amp; Rule-Tuning Loop
            </h3>
            {alert.analyst_verdict && (
              <span className="text-[11px] font-mono font-semibold text-[#0071e3]">
                Verified: {alert.analyst_verdict}
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              disabled={busy}
              onClick={() => onSetVerdict(alert.id, "TRUE_POSITIVE")}
              className="px-3.5 py-1.5 rounded-full text-xs font-medium bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 transition disabled:opacity-50"
            >
              Confirm True Positive
            </button>
            <button
              disabled={busy}
              onClick={() => onSetVerdict(alert.id, "BENIGN_TRUE_POSITIVE")}
              className="px-3.5 py-1.5 rounded-full text-xs font-medium bg-amber-50 hover:bg-amber-100 text-amber-800 border border-amber-200 transition disabled:opacity-50"
            >
              Mark Benign TP
            </button>
          </div>

          <div className="pt-3 border-t border-black/[0.05] space-y-2.5">
            <input
              type="text"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              placeholder="Rule suppression justification..."
              className="w-full px-4 py-2 rounded-full bg-[#f5f5f7] border border-transparent text-xs text-[#1d1d1f] focus:outline-none focus:bg-white focus:border-[#0071e3]/50 focus:ring-4 focus:ring-[#0071e3]/10 transition"
            />
            <div className="flex flex-wrap items-center gap-2">
              <button
                disabled={busy}
                onClick={() => onTuneFalsePositive(alert.id, justification)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-medium bg-[#0071e3] hover:bg-[#0077ed] text-white transition shadow-sm disabled:opacity-50"
              >
                <FileDiff className="h-3.5 w-3.5" />
                Mark False Positive &amp; Generate Rule Patch
              </button>

              {alert.rule_patches.length > 0 && (
                <button
                  onClick={() => onOpenRuleModal(alert.rule_patches[alert.rule_patches.length - 1])}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-medium bg-[#f5f5f7] hover:bg-[#e8e8ed] text-[#1d1d1f] border border-black/[0.06] transition"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-[#0071e3]" />
                  View Patch #{alert.rule_patches[alert.rule_patches.length - 1].wazuh_rule_id}
                </button>
              )}
            </div>
          </div>
        </section>

        {/* HITL Containment Approval Boundary */}
        <section className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_2px_16px_rgba(0,0,0,0.03)] p-5 space-y-3.5">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-600" />
            <h3 className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#86868b]">
              HITL Containment Queue (Advisory Only Until Approved)
            </h3>
          </div>

          {alert.approval_items.length === 0 ? (
            <p className="text-xs text-[#86868b]">No containment actions staged for this alert.</p>
          ) : (
            <div className="space-y-3">
              {alert.approval_items.map((item) => (
                <div
                  key={item.id}
                  className="rounded-2xl bg-[#f5f5f7]/80 border border-black/[0.05] p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="h-4 w-4 text-rose-600" />
                      <span className="font-mono text-xs font-bold text-[#1d1d1f] uppercase">
                        {item.action_type}
                      </span>
                      <span className="font-mono text-xs text-[#0071e3] font-medium">
                        {item.target}
                      </span>
                    </div>
                    <span
                      className={`px-2.5 py-0.5 rounded-full font-mono text-[10px] font-semibold border ${
                        item.status === "EXECUTED"
                          ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                          : item.status === "REJECTED"
                          ? "bg-white text-[#6e6e73] border-black/[0.08]"
                          : "bg-amber-50 text-amber-700 border-amber-200"
                      }`}
                    >
                      {item.status}
                    </span>
                  </div>

                  <p className="text-xs text-[#6e6e73]">{item.description}</p>

                  {item.execution_result && (
                    <div className="text-[11px] font-mono text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-xl p-2.5">
                      {item.execution_result}
                    </div>
                  )}

                  {item.status === "PENDING" && (
                    <div className="flex items-center gap-2 pt-1">
                      <button
                        disabled={busy}
                        onClick={() => onApproveAction(item.id)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium bg-[#1d1d1f] hover:bg-black text-white transition disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        Approve Containment
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => onRejectAction(item.id)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium bg-white hover:bg-[#e8e8ed] text-[#1d1d1f] border border-black/[0.08] transition disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5 text-[#6e6e73]" />
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* 15-Minute Host Context Timeline */}
        <section className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_2px_16px_rgba(0,0,0,0.03)] p-5 space-y-3.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[#0071e3]" />
              <h3 className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#86868b]">
                15-Minute Host Context Timeline
              </h3>
            </div>
            {ctx && (
              <span className="text-[11px] font-mono text-[#86868b]">
                {ctx.total_events} buffered events
              </span>
            )}
          </div>

          {triage && triage.attack_timeline.length > 0 && (
            <div className="space-y-2.5 border-l-2 border-[#0071e3]/30 pl-3.5 ml-1">
              {triage.attack_timeline.map((step, i) => (
                <div key={i} className="text-xs space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[10px] font-medium text-[#0071e3]">
                      {step.timestamp}
                    </span>
                    <span className="font-mono text-[10px] text-[#86868b]">
                      [{step.evidence_field}]
                    </span>
                  </div>
                  <div className="text-[#1d1d1f]">{step.event}</div>
                </div>
              ))}
            </div>
          )}

          {ctx && ctx.process_tree.length > 0 && (
            <div className="pt-3 border-t border-black/[0.05] space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#86868b] uppercase tracking-[0.05em]">
                <Terminal className="h-3.5 w-3.5" />
                Process Creation Tree
              </div>
              <div className="space-y-1.5">
                {ctx.process_tree.map((p, idx) => (
                  <div
                    key={idx}
                    className="text-[11px] font-mono bg-[#1d1d1f] text-[#f5f5f7] rounded-2xl px-3.5 py-2.5 break-all"
                  >
                    <span className="text-[#86868b]">
                      {p.parent_process || "init"}({p.ppid ?? "?"}) →{" "}
                    </span>
                    <span className="text-sky-300 font-semibold">
                      {p.process_name || "proc"}({p.pid ?? "?"})
                    </span>
                    {p.command_line && (
                      <div className="text-slate-300 mt-1">{p.command_line}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {ctx && ctx.outbound_connections.length > 0 && (
            <div className="pt-3 border-t border-black/[0.05] space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#86868b] uppercase tracking-[0.05em]">
                <Globe className="h-3.5 w-3.5" />
                Outbound Network Connections
              </div>
              <div className="space-y-1.5">
                {ctx.outbound_connections.map((c, idx) => (
                  <div
                    key={idx}
                    className="text-[11px] font-mono bg-[#f5f5f7] border border-black/[0.05] rounded-xl px-3 py-2 text-[#1d1d1f]"
                  >
                    {c.process_name || "proc"} → <span className="text-[#0071e3] font-semibold">{c.dst_ip}:{c.dst_port ?? "?"}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* Raw JSON Payload */}
        <section className="rounded-3xl bg-white border border-black/[0.05] overflow-hidden shadow-[0_2px_16px_rgba(0,0,0,0.03)]">
          <button
            onClick={() => setShowRawJson((v) => !v)}
            className="w-full px-5 py-3.5 flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.06em] text-[#6e6e73] hover:bg-[#f5f5f7]/70 transition"
          >
            <span>Raw Wazuh / Sysmon JSON Payload</span>
            {showRawJson ? (
              <ChevronUp className="h-4 w-4 text-[#86868b]" />
            ) : (
              <ChevronDown className="h-4 w-4 text-[#86868b]" />
            )}
          </button>
          {showRawJson && (
            <pre className="p-5 bg-[#1d1d1f] text-[#f5f5f7] text-[11px] font-mono overflow-x-auto leading-relaxed">
              {JSON.stringify(alert.raw_payload, null, 2)}
            </pre>
          )}
        </section>
      </div>
    </aside>
  );
}
