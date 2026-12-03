import { useCallback, useEffect, useState } from "react";
import {
  approveAction,
  fetchAlertDetail,
  fetchAlerts,
  fetchActions,
  fetchAudit,
  fetchHealth,
  fetchMetrics,
  fetchRules,
  rejectAction,
  setAlertVerdict,
  triggerReplayBurst,
  tuneFalsePositive,
} from "./api";
import { ApprovalQueuePanel } from "./components/ApprovalQueuePanel";
import { InvestigationDrawer } from "./components/InvestigationDrawer";
import { MetricsHeader } from "./components/MetricsHeader";
import { RuleDiffModal } from "./components/RuleDiffModal";
import { TriageQueue } from "./components/TriageQueue";
import type {
  AlertDetail,
  AlertSummary,
  ApprovalItem,
  AuditResponse,
  Metrics,
  RulePatch,
  VerdictType,
} from "./types";

export default function App() {
  const [triageMode, setTriageMode] = useState("mock");
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [alerts, setAlerts] = useState<AlertSummary[]>([]);
  const [actions, setActions] = useState<ApprovalItem[]>([]);
  const [rules, setRules] = useState<RulePatch[]>([]);
  const [audit, setAudit] = useState<AuditResponse | null>(null);

  const [selectedAlert, setSelectedAlert] = useState<AlertDetail | null>(null);
  const [activeRuleModal, setActiveRuleModal] = useState<RulePatch | null>(null);

  const [search, setSearch] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("");
  const [prefilterScope, setPrefilterScope] = useState("ESCALATED");
  const [minLevel, setMinLevel] = useState(0);

  const [activeTab, setActiveTab] = useState<"queue" | "governance">("queue");
  const [loading, setLoading] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [busy, setBusy] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setBannerError(null);
    try {
      const [healthRes, metricsRes, alertsRes, actionsRes, rulesRes, auditRes] = await Promise.all([
        fetchHealth(),
        fetchMetrics(),
        fetchAlerts({
          prefilter_status: prefilterScope,
          verdict: verdictFilter || undefined,
          min_level: minLevel > 0 ? minLevel : undefined,
          search: search.trim() || undefined,
        }),
        fetchActions(),
        fetchRules(),
        fetchAudit(),
      ]);
      setTriageMode(healthRes.triage_mode);
      setMetrics(metricsRes);
      setAlerts(alertsRes);
      setActions(actionsRes);
      setRules(rulesRes);
      setAudit(auditRes);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [prefilterScope, verdictFilter, minLevel, search]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const showToast = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 4000);
  };

  const handleSelectAlert = async (id: number) => {
    try {
      const detail = await fetchAlertDetail(id);
      setSelectedAlert(detail);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to fetch alert detail");
    }
  };

  const handleReplay = async () => {
    setReplaying(true);
    setBannerError(null);
    try {
      const res = await triggerReplayBurst();
      showToast(
        `Replayed ${res.replayed} events (${res.dispositions.ESCALATED || 0} escalated, ${
          res.dispositions.DROPPED_LOW_SEVERITY || 0
        } dropped, ${res.dispositions.DEDUPLICATED || 0} deduped).`
      );
      await loadAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Replay failed");
    } finally {
      setReplaying(false);
    }
  };

  const handleApproveAction = async (actionId: number) => {
    setBusy(true);
    try {
      await approveAction(actionId);
      showToast(`Containment action #${actionId} approved & executed under HITL audit.`);
      await loadAll();
      if (selectedAlert) {
        setSelectedAlert(await fetchAlertDetail(selectedAlert.id));
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  };

  const handleRejectAction = async (actionId: number) => {
    setBusy(true);
    try {
      await rejectAction(actionId);
      showToast(`Containment action #${actionId} rejected.`);
      await loadAll();
      if (selectedAlert) {
        setSelectedAlert(await fetchAlertDetail(selectedAlert.id));
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Rejection failed");
    } finally {
      setBusy(false);
    }
  };

  const handleTuneFalsePositive = async (alertId: number, justification: string) => {
    setBusy(true);
    try {
      const patch = await tuneFalsePositive(alertId, justification);
      showToast(`Generated Wazuh rule #${patch.wazuh_rule_id} with TP regression check.`);
      setActiveRuleModal(patch);
      await loadAll();
      setSelectedAlert(await fetchAlertDetail(alertId));
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Rule tuning failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSetVerdict = async (alertId: number, verdict: VerdictType) => {
    setBusy(true);
    try {
      const updated = await setAlertVerdict(alertId, verdict);
      setSelectedAlert(updated);
      showToast(`Recorded analyst verdict: ${verdict}`);
      await loadAll();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to record verdict");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#fbfbfd] text-[#1d1d1f] flex flex-col">
      <MetricsHeader
        metrics={metrics}
        triageMode={triageMode}
        replaying={replaying}
        loading={loading}
        onReplay={handleReplay}
        onRefresh={() => void loadAll()}
      />

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-5 sm:px-8 py-6 space-y-5">
        {bannerError && (
          <div className="rounded-2xl bg-rose-50 border border-rose-200 px-5 py-3 text-xs text-rose-800 flex items-center justify-between">
            <span>{bannerError}</span>
            <button
              onClick={() => setBannerError(null)}
              className="text-rose-700 hover:text-rose-950 font-semibold"
            >
              Dismiss
            </button>
          </div>
        )}

        {toast && (
          <div className="rounded-2xl bg-[#0071e3]/10 border border-[#0071e3]/20 px-5 py-3 text-xs font-medium text-[#0071e3]">
            {toast}
          </div>
        )}

        <div className="flex items-center justify-between">
          <div className="inline-flex items-center p-1 rounded-full bg-[#e8e8ed]/80 border border-black/[0.04]">
            <button
              onClick={() => setActiveTab("queue")}
              className={`px-5 py-1.5 rounded-full text-xs font-medium transition ${
                activeTab === "queue"
                  ? "bg-white text-[#1d1d1f] shadow-sm"
                  : "text-[#6e6e73] hover:text-[#1d1d1f]"
              }`}
            >
              Live SOC Triage Queue ({alerts.length})
            </button>
            <button
              onClick={() => setActiveTab("governance")}
              className={`px-5 py-1.5 rounded-full text-xs font-medium transition ${
                activeTab === "governance"
                  ? "bg-white text-[#1d1d1f] shadow-sm"
                  : "text-[#6e6e73] hover:text-[#1d1d1f]"
              }`}
            >
              HITL Approvals, Rule Patches &amp; Audit ({metrics?.pending_approvals_count ?? 0}{" "}
              pending)
            </button>
          </div>
        </div>

        {activeTab === "queue" ? (
          <TriageQueue
            alerts={alerts}
            selectedId={selectedAlert?.id ?? null}
            search={search}
            verdictFilter={verdictFilter}
            prefilterScope={prefilterScope}
            minLevel={minLevel}
            onSearchChange={setSearch}
            onVerdictFilterChange={setVerdictFilter}
            onPrefilterScopeChange={setPrefilterScope}
            onMinLevelChange={setMinLevel}
            onSelectAlert={(id) => void handleSelectAlert(id)}
          />
        ) : (
          <ApprovalQueuePanel
            actions={actions}
            rules={rules}
            audit={audit}
            busy={busy}
            onApprove={(id) => void handleApproveAction(id)}
            onReject={(id) => void handleRejectAction(id)}
            onViewRule={(patch) => setActiveRuleModal(patch)}
          />
        )}
      </main>

      <InvestigationDrawer
        alert={selectedAlert}
        busy={busy}
        onClose={() => setSelectedAlert(null)}
        onApproveAction={(id) => void handleApproveAction(id)}
        onRejectAction={(id) => void handleRejectAction(id)}
        onTuneFalsePositive={(id, just) => void handleTuneFalsePositive(id, just)}
        onSetVerdict={(id, verdict) => void handleSetVerdict(id, verdict)}
        onOpenRuleModal={(patch) => setActiveRuleModal(patch)}
      />

      <RuleDiffModal patch={activeRuleModal} onClose={() => setActiveRuleModal(null)} />
    </div>
  );
}
