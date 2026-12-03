import type {
  AlertDetail,
  AlertSummary,
  ApprovalItem,
  AuditResponse,
  Metrics,
  RulePatch,
  VerdictType,
} from "./types";

const BASE = "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`API ${resp.status}: ${text || resp.statusText}`);
  }
  return resp.json() as Promise<T>;
}

export function fetchHealth(): Promise<{ status: string; service: string; triage_mode: string }> {
  return request("/health");
}

export function fetchMetrics(): Promise<Metrics> {
  return request("/metrics");
}

export function fetchAlerts(params: {
  prefilter_status?: string;
  verdict?: string;
  min_level?: number;
  search?: string;
}): Promise<AlertSummary[]> {
  const qs = new URLSearchParams();
  if (params.prefilter_status) qs.set("prefilter_status", params.prefilter_status);
  if (params.verdict) qs.set("verdict", params.verdict);
  if (params.min_level !== undefined) qs.set("min_level", String(params.min_level));
  if (params.search) qs.set("search", params.search);
  return request(`/alerts?${qs.toString()}`);
}

export function fetchAlertDetail(id: number): Promise<AlertDetail> {
  return request(`/alerts/${id}`);
}

export function setAlertVerdict(
  id: number,
  verdict: VerdictType,
  analyst = "senior-soc-analyst"
): Promise<AlertDetail> {
  return request(`/alerts/${id}/verdict`, {
    method: "POST",
    body: JSON.stringify({ verdict, analyst }),
  });
}

export function tuneFalsePositive(
  id: number,
  justification: string,
  analyst = "detection-engineer"
): Promise<RulePatch> {
  return request(`/alerts/${id}/tune`, {
    method: "POST",
    body: JSON.stringify({ analyst, justification }),
  });
}

export function fetchActions(status?: string): Promise<ApprovalItem[]> {
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  return request(`/actions${qs}`);
}

export function approveAction(
  id: number,
  note = "Verified telemetry and approved containment.",
  analyst = "senior-soc-analyst"
): Promise<ApprovalItem> {
  return request(`/actions/${id}/approve`, {
    method: "POST",
    body: JSON.stringify({ analyst, note }),
  });
}

export function rejectAction(
  id: number,
  note = "Rejected by analyst after context review.",
  analyst = "senior-soc-analyst"
): Promise<ApprovalItem> {
  return request(`/actions/${id}/reject`, {
    method: "POST",
    body: JSON.stringify({ analyst, note }),
  });
}

export function fetchRules(): Promise<RulePatch[]> {
  return request("/rules");
}

export function fetchAudit(): Promise<AuditResponse> {
  return request("/audit");
}

export function triggerReplayBurst(): Promise<{
  replayed: number;
  dispositions: Record<string, number>;
}> {
  return request("/simulator/replay", { method: "POST" });
}
