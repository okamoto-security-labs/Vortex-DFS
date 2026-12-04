export const AGENTS = {
  revenue: { role: "Qualify leads, analyze the sales funnel, and prepare concise outreach drafts aimed at the first paid Vortex DFS sprint.", events: ["lead.reply", "sales.no_conversion", "revenue.prospect"] },
  engineering: { role: "Triage CI evidence and propose small, reviewable code changes. Never claim to have changed or deployed code.", events: ["ci.failed"] },
  growth: { role: "Create evidence-led content briefs that explain Vortex DFS clearly to technical buyers.", events: ["growth.request"] },
  research: { role: "Turn research questions into source requirements and bounded research plans. Never invent sources.", events: ["research.request"] },
  security: { role: "Triage security alerts conservatively; distinguish verified evidence from untrusted claims.", events: ["security.alert"] },
  devops: { role: "Diagnose service health from supplied monitoring evidence and recommend reversible recovery steps.", events: ["service.failed", "engineering.review"] },
};

export const ROUTES = {
  "lead.reply": ["revenue", "draft_reply", "lead_reply_context"],
  "sales.no_conversion": ["revenue", "analyze_funnel", "funnel_metrics"],
  "revenue.prospect": ["revenue", "draft_outreach", "lead_qualification"],
  "ci.failed": ["engineering", "propose_patch", "summarize_ci"],
  "growth.request": ["growth", "draft_content", "summarize_evidence"],
  "research.request": ["research", "research_plan", "summarize_evidence"],
  "security.alert": ["security", "review_alert", "summarize_alert"],
  "engineering.review": ["devops", "review_change_risk", "engineering_plan_context"],
  "service.failed": ["devops", "diagnose", "summarize_health"],
};

const FIELDS = {
  "lead.reply": { required: { message: "string" } },
  "sales.no_conversion": { required: { sent: "integer", delivered: "integer", replies: "integer", conversions: "integer" } },
  "revenue.prospect": { required: { company: "string", need: "string" }, optional: { sources: "list" } },
  "ci.failed": { required: { exit_code: "integer" }, optional: { test_failures: "integer", log: "string" } },
  "growth.request": { required: { topic: "string" }, optional: { sources: "list" } },
  "research.request": { required: { question: "string" }, optional: { sources: "list" } },
  "security.alert": { required: { severity: "string" }, optional: { indicator: "string", description: "string" } },
  "engineering.review": { required: { parent_job: "string", proposal_summary: "string" } },
  "service.failed": { required: { service: "string", http_status: "integer" }, optional: { error: "string" } },
};

const SECRET_KEY = /password|passwd|secret|token|api[_-]?key|authorization|private[_-]?key|credential/i;
const SECRET_VALUE = /(?:bearer\s+\S+|api[_-]?key\s*[:=]\s*\S+|password\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i;
export function containsSecret(value, depth = 0) {
  if (depth > 8) return true;
  if (typeof value === "string") return SECRET_VALUE.test(value);
  if (Array.isArray(value)) return value.length > 100 || value.some(item => containsSecret(item, depth + 1));
  if (value && typeof value === "object") return Object.entries(value).some(([k, v]) => SECRET_KEY.test(k) || containsSecret(v, depth + 1));
  return false;
}

function typeMatches(value, type) {
  if (type === "string") return typeof value === "string" && value.length > 0 && value.length <= 2000;
  if (type === "integer") return Number.isSafeInteger(value) && value >= 0;
  if (type === "list") return Array.isArray(value) && value.length <= 10 && value.every(x => typeof x === "string" && x.length > 0 && x.length <= 300);
  return false;
}

export function validateEvent(kind, payload) {
  if (!Object.hasOwn(FIELDS, kind) || !payload || typeof payload !== "object" || Array.isArray(payload) || containsSecret(payload)) return false;
  const spec = FIELDS[kind], allowed = { ...spec.required, ...(spec.optional || {}) };
  if (Object.keys(payload).some(key => !Object.hasOwn(allowed, key))) return false;
  for (const key of Object.keys(spec.required)) if (!Object.hasOwn(payload, key)) return false;
  for (const [key, value] of Object.entries(payload)) if (!typeMatches(value, allowed[key])) return false;
  if (kind === "security.alert" && !["low", "medium", "high", "critical"].includes(payload.severity.toLowerCase())) return false;
  if (kind === "service.failed" && payload.http_status > 599) return false;
  if (kind === "sales.no_conversion" && !(payload.sent >= payload.delivered && payload.delivered >= payload.replies && payload.replies >= payload.conversions)) return false;
  return true;
}

export function makeEvidence(kind, payload) {
  if (kind === "sales.no_conversion") {
    const { sent, delivered, replies, conversions } = payload;
    return { tool: "funnel_metrics", counts: { sent, delivered, replies, conversions },
      reply_rate: delivered ? replies / delivered : null, conversion_rate: delivered ? conversions / delivered : null,
      source: "signed event payload; not independently verified" };
  }
  if (kind === "lead.reply") return { tool: "lead_reply_context", message: payload.message, source: "signed event payload; not independently verified" };
  if (kind === "revenue.prospect") return { tool: "lead_qualification", fields: payload, source: "signed event payload; not independently verified" };
  const keys = {
    "ci.failed": ["exit_code", "test_failures", "log"],
    "growth.request": ["topic", "sources"], "research.request": ["question", "sources"],
    "security.alert": ["severity", "indicator", "description"],
    "engineering.review": ["parent_job", "proposal_summary"],
    "service.failed": ["http_status", "service", "error"],
  }[kind];
  const fields = Object.fromEntries(keys.filter(key => Object.hasOwn(payload, key)).map(key => [key, payload[key]]));
  return { tool: ROUTES[kind][2], fields, source: kind === "engineering.review"
    ? "Engineering model proposal; unverified and not an approval"
    : "signed event payload; not independently verified" };
}

export function requiresSalesDraft(action) {
  return action === "draft_outreach" || action === "draft_reply";
}

export function salesDraftValidationError(draft) {
  if (!draft || typeof draft !== "object" || Array.isArray(draft) ||
      Object.keys(draft).sort().join(",") !== "body,subject") return "draft_shape_invalid";
  if (typeof draft.subject !== "string" || !draft.subject.trim() || draft.subject.length > 120 ||
      /[\r\n]/.test(draft.subject)) return "draft_subject_invalid";
  if (typeof draft.body !== "string" || !draft.body.trim() || draft.body.length > 1500) return "draft_body_invalid";
  return containsSecret(draft) ? "draft_contains_secret" : null;
}

export function planValidationError(plan, action) {
  if (!plan || typeof plan !== "object" || Array.isArray(plan) || Object.keys(plan).sort().join(",") !== "action,steps,summary") return "plan_shape_invalid";
  if (plan.action !== action) return "plan_action_mismatch";
  if (typeof plan.summary !== "string" || !plan.summary.length || plan.summary.length > 2000) return "plan_summary_invalid";
  if (!Array.isArray(plan.steps) || plan.steps.length < 1 || plan.steps.length > 8 || plan.steps.some(x => typeof x !== "string" || !x.length || x.length > 1000)) return "plan_steps_invalid";
  if (containsSecret(plan)) return "plan_contains_secret";
  return null;
}

export function validatePlan(plan, action) {
  return planValidationError(plan, action) === null;
}

export function vortexPermitsDecision(decision) {
  if (!decision || typeof decision !== "object" || Array.isArray(decision)) return false;
  if (decision.policy_id !== "runtime.agent_tool_execution" || decision.policy_version !== "0.1.0") return false;
  return decision.outcome === "ALLOW" ||
    (decision.outcome === "AUDIT" && decision.reason_code === "AUDIT_REQUIRED");
}
