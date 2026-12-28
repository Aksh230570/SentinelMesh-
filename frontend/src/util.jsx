import React from "react";

export const ROLE_LABEL = {
  tier1_analyst: "Tier 1 analyst",
  tier2_responder: "Tier 2 responder",
  soc_manager: "SOC manager",
};

export const STATUS_LABEL = {
  new: "New",
  investigated: "Awaiting approval",
  closed_benign: "Closed as benign (confirm)",
  approved: "Approved",
  rejected: "Rejected",
};

export function RiskBadge({ risk }) {
  if (!risk) return <span className="badge badge-none">Not assessed</span>;
  return <span className={`badge badge-${risk}`}>{risk}</span>;
}

export function StatusBadge({ status }) {
  return <span className={`status status-${status}`}>{STATUS_LABEL[status] || status}</span>;
}

// Highlight evidence IDs such as [T1110.001], CVE-2026-59797, G0007 or AC-7 inside text.
const ID_RE = /(\bT\d{4}(?:\.\d{3})?\b|\bCVE-\d{4}-\d{4,}\b|\bG\d{4}\b|\b[A-Z]{2}-\d{1,2}(?:\(\d+\))?(?![\d-]))/g;

export function WithIds({ text }) {
  if (!text) return null;
  const clean = text.replace(/\[(\s*(?:T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,}|G\d{4}|[A-Z]{2}-\d{1,2}(?:\(\d+\))?)\s*)\]/g, "$1");
  return clean.split(ID_RE).map((part, i) =>
    i % 2 === 1 ? <span key={i} className="idchip">{part}</span> : <React.Fragment key={i}>{part}</React.Fragment>
  );
}

export function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "medium" }) + " IST";
}
