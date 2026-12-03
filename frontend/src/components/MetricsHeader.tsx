import {
  Activity,
  CheckCircle2,
  Clock,
  Filter,
  Lock,
  Play,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import type { Metrics } from "../types";

interface MetricsHeaderProps {
  metrics: Metrics | null;
  triageMode: string;
  replaying: boolean;
  loading: boolean;
  onReplay: () => void;
  onRefresh: () => void;
}

export function MetricsHeader({
  metrics,
  triageMode,
  replaying,
  loading,
  onReplay,
  onRefresh,
}: MetricsHeaderProps) {
  const m = metrics;

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-black/[0.06] bg-white/75 backdrop-blur-2xl supports-[backdrop-filter]:bg-white/70">
        <div className="max-w-[1440px] mx-auto px-5 sm:px-8 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-8 w-8 rounded-xl bg-[#1d1d1f] flex items-center justify-center text-white shadow-sm">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="flex items-center gap-2.5">
              <span className="text-[15px] font-semibold tracking-tight text-[#1d1d1f]">
                AegisTriage
              </span>
              <span className="hidden sm:inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-700 border border-emerald-500/20">
                <Lock className="h-3 w-3" />
                HITL Containment Gate
              </span>
              <span className="hidden md:inline-flex px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-[#f5f5f7] text-[#6e6e73] border border-black/[0.06]">
                mode: {triageMode}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={onReplay}
              disabled={replaying}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full text-xs font-medium bg-[#0071e3] hover:bg-[#0077ed] active:scale-[0.98] disabled:opacity-60 text-white transition shadow-sm"
            >
              <Play className={`h-3 w-3 fill-current ${replaying ? "animate-pulse" : ""}`} />
              {replaying ? "Streaming Replay..." : "Simulate Attack & Noise"}
            </button>
            <button
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium bg-[#f5f5f7] hover:bg-[#e8e8ed] text-[#1d1d1f] border border-black/[0.06] transition"
            >
              <RefreshCw className={`h-3 w-3 text-[#6e6e73] ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>
      </header>

      <section className="max-w-[1440px] w-full mx-auto px-5 sm:px-8 pt-8 pb-2">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 mb-6">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.08em] text-[#0071e3] mb-1.5">
              Pre-Filter : Enrich : Triage : Contain
            </p>
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-[-0.03em] text-[#1d1d1f]">
              SOC Triage Console
            </h1>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] p-5 transition hover:shadow-[0_8px_30px_rgba(0,0,0,0.06)]">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-[#6e6e73]">Noise Reduction</span>
              <span className="h-8 w-8 rounded-full bg-[#0071e3]/10 flex items-center justify-center text-[#0071e3]">
                <Filter className="h-4 w-4" />
              </span>
            </div>
            <div className="text-3xl font-semibold tracking-[-0.03em] tabular-nums text-[#1d1d1f]">
              {m ? `${m.noise_reduction_pct.toFixed(1)}%` : "--"}
            </div>
            <div className="mt-1.5 text-xs text-[#86868b] font-mono">
              {m ? `${m.dropped_low_severity_count} dropped · ${m.deduplicated_count} deduped` : ""}
            </div>
          </div>

          <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] p-5 transition hover:shadow-[0_8px_30px_rgba(0,0,0,0.06)]">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-[#6e6e73]">Mean Time to Triage</span>
              <span className="h-8 w-8 rounded-full bg-amber-500/10 flex items-center justify-center text-amber-600">
                <Clock className="h-4 w-4" />
              </span>
            </div>
            <div className="text-3xl font-semibold tracking-[-0.03em] tabular-nums text-[#1d1d1f]">
              {m ? `${m.mean_time_to_triage_ms.toFixed(1)} ms` : "--"}
            </div>
            <div className="mt-1.5 text-xs text-[#86868b] font-mono">
              {m ? `${m.total_tokens_used.toLocaleString()} tokens processed` : ""}
            </div>
          </div>

          <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] p-5 transition hover:shadow-[0_8px_30px_rgba(0,0,0,0.06)]">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-[#6e6e73]">Precision / Recall</span>
              <span className="h-8 w-8 rounded-full bg-emerald-500/10 flex items-center justify-center text-emerald-600">
                <Activity className="h-4 w-4" />
              </span>
            </div>
            <div className="text-3xl font-semibold tracking-[-0.03em] tabular-nums text-[#1d1d1f]">
              {m ? `${m.precision.toFixed(0)}% / ${m.recall.toFixed(0)}%` : "--"}
            </div>
            <div className="mt-1.5 text-xs text-[#86868b] font-mono">
              {m ? `F1 ${m.f1_score.toFixed(1)}% · ${m.evaluated_samples_count} evaluated` : ""}
            </div>
          </div>

          <div className="rounded-3xl bg-white border border-black/[0.05] shadow-[0_4px_24px_rgba(0,0,0,0.04)] p-5 transition hover:shadow-[0_8px_30px_rgba(0,0,0,0.06)]">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-medium text-[#6e6e73]">Analyst Agreement</span>
              <span className="h-8 w-8 rounded-full bg-violet-500/10 flex items-center justify-center text-violet-600">
                <CheckCircle2 className="h-4 w-4" />
              </span>
            </div>
            <div className="text-3xl font-semibold tracking-[-0.03em] tabular-nums text-[#1d1d1f]">
              {m ? `${m.analyst_agreement_rate.toFixed(1)}%` : "--"}
            </div>
            <div className="mt-1.5 text-xs text-[#86868b] font-mono">
              {m
                ? `${m.pending_approvals_count} HITL pending · ${m.rule_patches_count} patches`
                : ""}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
