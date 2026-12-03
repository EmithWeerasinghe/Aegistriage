import { AlertTriangle, ChevronRight, Cpu, Layers, Search, Shield } from "lucide-react";
import type { AlertSummary } from "../types";

interface TriageQueueProps {
  alerts: AlertSummary[];
  selectedId: number | null;
  search: string;
  verdictFilter: string;
  prefilterScope: string;
  minLevel: number;
  onSearchChange: (val: string) => void;
  onVerdictFilterChange: (val: string) => void;
  onPrefilterScopeChange: (val: string) => void;
  onMinLevelChange: (val: number) => void;
  onSelectAlert: (id: number) => void;
}

function severityBadge(level: number) {
  if (level >= 12) {
    return "bg-rose-50 text-rose-700 border-rose-200";
  }
  if (level >= 9) {
    return "bg-orange-50 text-orange-700 border-orange-200";
  }
  if (level >= 5) {
    return "bg-amber-50 text-amber-700 border-amber-200";
  }
  return "bg-[#f5f5f7] text-[#6e6e73] border-black/[0.08]";
}

function verdictBadge(verdict: string | undefined) {
  switch (verdict) {
    case "TRUE_POSITIVE":
      return "bg-rose-50 text-rose-700 border-rose-200";
    case "BENIGN_TRUE_POSITIVE":
      return "bg-amber-50 text-amber-700 border-amber-200";
    case "FALSE_POSITIVE":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    default:
      return "bg-[#f5f5f7] text-[#6e6e73] border-black/[0.08]";
  }
}

export function TriageQueue({
  alerts,
  selectedId,
  search,
  verdictFilter,
  prefilterScope,
  minLevel,
  onSearchChange,
  onVerdictFilterChange,
  onPrefilterScopeChange,
  onMinLevelChange,
  onSelectAlert,
}: TriageQueueProps) {
  return (
    <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] overflow-hidden">
      <div className="px-6 py-4 border-b border-black/[0.06] flex flex-wrap items-center gap-3 justify-between bg-white">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="h-4 w-4 text-[#86868b] absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search host, rule ID, process, or command..."
            className="w-full pl-10 pr-4 py-2 rounded-full bg-[#f5f5f7] border border-transparent text-xs text-[#1d1d1f] placeholder-[#86868b] focus:outline-none focus:bg-white focus:border-[#0071e3]/50 focus:ring-4 focus:ring-[#0071e3]/10 transition"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by AI Verdict"
            value={verdictFilter}
            onChange={(e) => onVerdictFilterChange(e.target.value)}
            className="px-3.5 py-2 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] border border-black/[0.04] text-xs font-medium text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/30 transition cursor-pointer"
          >
            <option value="">All AI Verdicts</option>
            <option value="TRUE_POSITIVE">TRUE_POSITIVE</option>
            <option value="BENIGN_TRUE_POSITIVE">BENIGN_TRUE_POSITIVE</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>

          <select
            aria-label="Filter by Pre-Filter Scope"
            value={prefilterScope}
            onChange={(e) => onPrefilterScopeChange(e.target.value)}
            className="px-3.5 py-2 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] border border-black/[0.04] text-xs font-medium text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/30 transition cursor-pointer"
          >
            <option value="ESCALATED">Escalated Queue Only</option>
            <option value="ALL">Include Dropped Noise</option>
          </select>

          <select
            aria-label="Minimum Rule Severity"
            value={minLevel}
            onChange={(e) => onMinLevelChange(Number(e.target.value))}
            className="px-3.5 py-2 rounded-full bg-[#f5f5f7] hover:bg-[#e8e8ed] border border-black/[0.04] text-xs font-medium text-[#1d1d1f] focus:outline-none focus:ring-2 focus:ring-[#0071e3]/30 transition cursor-pointer"
          >
            <option value={0}>Severity: All (0+)</option>
            <option value={5}>Severity: 5+ (Escalated)</option>
            <option value={9}>Severity: 9+ (High)</option>
            <option value={12}>Severity: 12+ (Critical)</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-black/[0.06] text-[11px] uppercase tracking-[0.06em] text-[#86868b] bg-[#fbfbfd]">
              <th className="py-3.5 px-6 font-semibold">Sev</th>
              <th className="py-3.5 px-4 font-semibold">Alert / Rule</th>
              <th className="py-3.5 px-4 font-semibold">Host &amp; Source</th>
              <th className="py-3.5 px-4 font-semibold">AI Verdict</th>
              <th className="py-3.5 px-4 font-semibold">Confidence</th>
              <th className="py-3.5 px-4 font-semibold">Telemetry</th>
              <th className="py-3.5 px-4 font-semibold">Status</th>
              <th className="py-3.5 px-6 text-right font-semibold">Inspect</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-black/[0.05] text-xs">
            {alerts.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-16 text-center text-[#6e6e73]">
                  <div className="flex flex-col items-center gap-2.5">
                    <div className="h-12 w-12 rounded-2xl bg-[#f5f5f7] flex items-center justify-center text-[#86868b]">
                      <Shield className="h-6 w-6" />
                    </div>
                    <p className="text-sm font-medium text-[#1d1d1f]">
                      No alerts in queue matching current filters.
                    </p>
                    <p className="text-xs text-[#86868b]">
                      Click &ldquo;Simulate Attack &amp; Noise&rdquo; in the top bar to stream
                      Wazuh and Sysmon telemetry.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              alerts.map((alert) => {
                const triage = alert.triage_result;
                const isSelected = alert.id === selectedId;
                return (
                  <tr
                    key={alert.id}
                    onClick={() => onSelectAlert(alert.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? "bg-[#0071e3]/[0.06]" : "hover:bg-[#f5f5f7]/75"
                    }`}
                  >
                    <td className="py-4 px-6 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center justify-center w-9 py-1 rounded-full border font-mono font-semibold text-[11px] ${severityBadge(
                          alert.rule_level
                        )}`}
                      >
                        L{alert.rule_level}
                      </span>
                    </td>

                    <td className="py-4 px-4 max-w-md">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] font-semibold text-[#0071e3]">
                          #{alert.rule_id}
                        </span>
                        <span className="font-medium text-[#1d1d1f] truncate">
                          {alert.rule_description}
                        </span>
                        {alert.occurrence_count > 1 && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#f5f5f7] text-[#1d1d1f] border border-black/[0.06] font-mono text-[10px] font-medium">
                            <Layers className="h-2.5 w-2.5 text-[#6e6e73]" />x
                            {alert.occurrence_count}
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-[#86868b] font-mono truncate mt-0.5">
                        {triage?.mitre_techniques?.length
                          ? triage.mitre_techniques.map((t) => t.id).join(" · ")
                          : alert.prefilter_status}
                      </div>
                    </td>

                    <td className="py-4 px-4 whitespace-nowrap">
                      <div className="font-mono font-medium text-[#1d1d1f]">{alert.host_id}</div>
                      <div className="text-[11px] text-[#86868b] uppercase">{alert.source}</div>
                    </td>

                    <td className="py-4 px-4 whitespace-nowrap">
                      {triage ? (
                        <span
                          className={`inline-flex items-center px-2.5 py-1 rounded-full border font-mono text-[11px] font-medium ${verdictBadge(
                            triage.verdict
                          )}`}
                        >
                          {triage.verdict}
                        </span>
                      ) : (
                        <span className="inline-flex items-center px-2.5 py-1 rounded-full border font-mono text-[11px] bg-[#f5f5f7] text-[#6e6e73] border-black/[0.06]">
                          PREFILTER_DROPPED
                        </span>
                      )}
                    </td>

                    <td className="py-4 px-4 whitespace-nowrap">
                      {triage ? (
                        <div className="flex items-center gap-2.5">
                          <div className="w-16 h-1.5 rounded-full bg-[#e8e8ed] overflow-hidden">
                            <div
                              className="h-full bg-[#0071e3] rounded-full"
                              style={{ width: `${Math.round(triage.confidence * 100)}%` }}
                            />
                          </div>
                          <span className="font-mono text-[11px] font-medium text-[#1d1d1f] tabular-nums">
                            {Math.round(triage.confidence * 100)}%
                          </span>
                        </div>
                      ) : (
                        <span className="text-[#86868b]">--</span>
                      )}
                    </td>

                    <td className="py-4 px-4 whitespace-nowrap font-mono text-[11px] text-[#6e6e73] tabular-nums">
                      {triage ? (
                        <div className="flex items-center gap-1.5">
                          <Cpu className="h-3 w-3 text-[#86868b]" />
                          <span>{triage.total_tokens} tok</span>
                          <span className="text-[#d2d2d7]">·</span>
                          <span>{triage.latency_ms.toFixed(1)} ms</span>
                        </div>
                      ) : (
                        <span className="text-emerald-700 font-medium">0 tok saved</span>
                      )}
                    </td>

                    <td className="py-4 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="px-2.5 py-1 rounded-full bg-[#f5f5f7] text-[#1d1d1f] font-mono text-[11px] font-medium border border-black/[0.06]">
                          {alert.status}
                        </span>
                        {alert.pending_actions_count > 0 && (
                          <span
                            title="HITL containment awaiting approval"
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-50 text-amber-700 border border-amber-200 font-mono text-[10px] font-semibold"
                          >
                            <AlertTriangle className="h-2.5 w-2.5" />
                            {alert.pending_actions_count}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-4 px-6 text-right">
                      <ChevronRight className="h-4 w-4 text-[#86868b] inline" />
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
