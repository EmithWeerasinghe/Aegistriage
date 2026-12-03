import { CheckCircle2, FileDiff, Lock, ShieldCheck, XCircle } from "lucide-react";
import type { ApprovalItem, AuditResponse, RulePatch } from "../types";

interface ApprovalQueuePanelProps {
  actions: ApprovalItem[];
  rules: RulePatch[];
  audit: AuditResponse | null;
  busy: boolean;
  onApprove: (id: number) => void;
  onReject: (id: number) => void;
  onViewRule: (patch: RulePatch) => void;
}

export function ApprovalQueuePanel({
  actions,
  rules,
  audit,
  busy,
  onApprove,
  onReject,
  onViewRule,
}: ApprovalQueuePanelProps) {
  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      {/* HITL Containment Approval Queue */}
      <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] overflow-hidden">
        <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between bg-[#fbfbfd]">
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 text-amber-600" />
            <h2 className="text-sm font-semibold tracking-tight text-[#1d1d1f]">
              HITL Containment Approval Queue
            </h2>
          </div>
          <span className="text-xs font-mono text-[#86868b]">{actions.length} staged</span>
        </div>

        <div className="divide-y divide-black/[0.05] max-h-[480px] overflow-y-auto">
          {actions.length === 0 ? (
            <div className="p-10 text-center text-xs text-[#86868b]">
              No containment actions staged yet.
            </div>
          ) : (
            actions.map((item) => (
              <div key={item.id} className="p-5 space-y-2 text-xs hover:bg-[#fbfbfd] transition">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-[#1d1d1f] uppercase">
                      {item.action_type}
                    </span>
                    <span className="font-mono font-medium text-[#0071e3]">{item.target}</span>
                    <span className="text-[#86868b] font-mono">Alert #{item.alert_id}</span>
                  </div>
                  <span
                    className={`px-2.5 py-0.5 rounded-full font-mono text-[10px] font-semibold border ${
                      item.status === "EXECUTED"
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : item.status === "REJECTED"
                        ? "bg-[#f5f5f7] text-[#6e6e73] border-black/[0.06]"
                        : "bg-amber-50 text-amber-700 border-amber-200"
                    }`}
                  >
                    {item.status}
                  </span>
                </div>
                <p className="text-[#6e6e73]">{item.description}</p>
                {item.status === "PENDING" && (
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      disabled={busy}
                      onClick={() => onApprove(item.id)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[#1d1d1f] hover:bg-black text-white font-medium transition disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      Approve
                    </button>
                    <button
                      disabled={busy}
                      onClick={() => onReject(item.id)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] text-[#1d1d1f] border border-black/[0.06] font-medium transition disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5 text-[#6e6e73]" />
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {/* Generated Rule Patches & Immutable Audit Log */}
      <div className="space-y-6">
        <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] overflow-hidden">
          <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between bg-[#fbfbfd]">
            <div className="flex items-center gap-2.5">
              <FileDiff className="h-4 w-4 text-[#0071e3]" />
              <h2 className="text-sm font-semibold tracking-tight text-[#1d1d1f]">
                Tuned Rule Patches (100001+)
              </h2>
            </div>
            <span className="text-xs font-mono text-[#86868b]">{rules.length} patches</span>
          </div>

          <div className="divide-y divide-black/[0.05] max-h-56 overflow-y-auto">
            {rules.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#86868b]">
                No False-Positive rule patches generated yet.
              </div>
            ) : (
              rules.map((patch) => (
                <div
                  key={patch.id}
                  className="p-5 flex items-center justify-between gap-3 text-xs hover:bg-[#fbfbfd] transition"
                >
                  <div>
                    <div className="font-mono font-semibold text-[#0071e3]">
                      Wazuh #{patch.wazuh_rule_id} (if_sid {patch.parent_rule_id})
                    </div>
                    <div className="text-[#6e6e73] mt-0.5">
                      Regression:{" "}
                      <span
                        className={
                          patch.regression_passed
                            ? "text-emerald-700 font-semibold"
                            : "text-rose-700 font-semibold"
                        }
                      >
                        {patch.regression_passed
                          ? `PASSED (${patch.tested_tp_count} TP tested)`
                          : "FAILED"}
                      </span>
                    </div>
                  </div>
                  <button
                    onClick={() => onViewRule(patch)}
                    className="px-3.5 py-1.5 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] text-[#1d1d1f] border border-black/[0.06] font-medium transition"
                  >
                    Inspect Diff
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Immutable Hash-Chained Audit Trail */}
        <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] overflow-hidden">
          <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between bg-[#fbfbfd]">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="h-4 w-4 text-emerald-600" />
              <h2 className="text-sm font-semibold tracking-tight text-[#1d1d1f]">
                Immutable Audit Log
              </h2>
            </div>
            {audit && (
              <span
                className={`px-2.5 py-0.5 rounded-full font-mono text-[10px] font-semibold border ${
                  audit.chain_valid
                    ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                    : "bg-rose-50 text-rose-700 border-rose-200"
                }`}
              >
                {audit.chain_valid ? "SHA-256 CHAIN VERIFIED" : "CHAIN TAMPERED"}
              </span>
            )}
          </div>
          <div className="divide-y divide-black/[0.05] max-h-60 overflow-y-auto">
            {!audit || audit.entries.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#86868b]">
                No audit records yet.
              </div>
            ) : (
              audit.entries.slice(0, 25).map((entry) => (
                <div key={entry.id} className="px-6 py-3 text-[11px] font-mono space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[#0071e3] font-semibold">{entry.event_type}</span>
                    <span className="text-[#86868b]">{entry.actor}</span>
                  </div>
                  <div className="text-[#6e6e73] truncate">
                    {entry.entity_type}#{entry.entity_id} · hash:{entry.entry_hash.slice(0, 14)}...
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
