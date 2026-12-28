import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { fmtTime, ROLE_LABEL, RiskBadge, StatusBadge, WithIds } from "../util.jsx";

const RANK = { tier1_analyst: 1, tier2_responder: 2, soc_manager: 3 };
const NEEDS = { low: "tier2_responder", medium: "tier2_responder", high: "tier2_responder", critical: "soc_manager" };

function Citations({ items }) {
  if (!items || items.length === 0) return <p className="muted small">No citations.</p>;
  return (
    <ul className="cites">
      {items.map((c, i) => (
        <li key={i}>
          <span className="idchip">{c.reference_id}</span>
          <span className="src">{c.source}</span>
          <div className="snippet">{c.snippet}</div>
        </li>
      ))}
    </ul>
  );
}

function Confidence({ value }) {
  const pct = Math.round((value || 0) * 100);
  return (
    <div className="conf" title={`Confidence ${pct}%`}>
      <div className="conf-bar"><div style={{ width: `${pct}%` }} /></div>
      <span>{pct}%</span>
    </div>
  );
}

function Trace({ trace }) {
  if (!trace || trace.length === 0) return null;
  const max = Math.max(...trace.map((t) => t.seconds), 0.01);
  return (
    <div className="card">
      <h2>Agent trace</h2>
      <p className="muted small">What the coordinator ran, in order. Threat intel and vulnerability run in parallel.</p>
      {trace.map((t, i) => (
        <div className="trace-row" key={i}>
          <span className="trace-name">{t.agent.replace("_", " ")}</span>
          <div className="trace-bar"><div className={t.status === "ok" ? "ok" : "bad"} style={{ width: `${Math.max(2, (t.seconds / max) * 100)}%` }} /></div>
          <span className="trace-sec">{t.seconds}s</span>
          <span className={t.status === "ok" ? "trace-ok" : "trace-bad"}>{t.status === "ok" ? "ok" : t.status}</span>
        </div>
      ))}
    </div>
  );
}

export default function Incident({ id, session, onBack }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  const [note, setNote] = useState("");
  const [deciding, setDeciding] = useState(false);

  const load = useCallback(async () => {
    try { setData(await api.incident(id)); setError(""); } catch (e) { setError(e.message); }
  }, [id]);
  useEffect(() => { load(); }, [load]);

  async function run() {
    setRunning(true); setError("");
    try { await api.investigate(id); await load(); } catch (e) { setError(e.message); }
    setRunning(false);
  }
  async function decide(decision) {
    setDeciding(true); setError("");
    try { await api.decide(id, decision, note); setNote(""); await load(); } catch (e) { setError(e.message); }
    setDeciding(false);
  }

  if (!data) return <div>{error ? <div className="error">{error}</div> : <p className="muted">Loading…</p>}</div>;

  const inc = data.incident;
  const rep = data.report;
  const needed = NEEDS[inc.risk || "critical"];
  const allowed = (RANK[session.role] || 0) >= RANK[needed];
  const decidable = inc.status === "investigated" || inc.status === "closed_benign";
  const mismatch = inc.true_label && inc.ml_label && inc.true_label.toLowerCase() !== inc.ml_label.toLowerCase();

  return (
    <div>
      <button className="ghost back" onClick={onBack}>← Back to queue</button>
      <div className="inc-head">
        <h1 className="mono">{inc.id}</h1>
        <RiskBadge risk={inc.risk} />
        <StatusBadge status={inc.status} />
      </div>
      {error && <div className="error">{error}</div>}

      <div className="card">
        <h2>Alert</h2>
        <div className="grid2">
          <div><span className="k">Host</span> <span className="mono">{inc.alert.host}</span>
            <span className="k"> Asset criticality</span> {inc.alert.asset_criticality || "unknown"}</div>
          <div><span className="k">Time (dataset)</span> {inc.alert.timestamp}</div>
        </div>
        <p className="observed">{inc.alert.event_summary}</p>
        <div className="grid2">
          <div><span className="k">ML pre-filter (Random Forest)</span> <b>{inc.ml_label}</b> <span className="muted">({Math.round(inc.ml_confidence * 100)}%)</span></div>
          <div className="evalref">
            <span className="k">Dataset ground truth (evaluation only)</span> <b>{inc.true_label}</b>
            {mismatch && <span className="miss"> ML prediction differs</span>}
          </div>
        </div>
      </div>

      {inc.status === "new" && (
        <div className="card center">
          <p>This incident has not been investigated yet.</p>
          <button className="primary" onClick={run} disabled={running}>
            {running ? "Running six agents… this can take up to a minute" : "Run investigation"}
          </button>
        </div>
      )}

      {rep && (
        <>
          <div className="card">
            <div className="card-head">
              <h2>Investigation summary</h2>
              <span className={data.stats.used_fallback ? "pill warn" : "pill good"}>
                {data.stats.skipped_after_triage ? "Short-circuited by Triage"
                  : data.stats.used_fallback ? "Template report (LLM output rejected)"
                  : (data.stats.unsupported_ids || []).length === 0 ? "All citations verified" : "Citations corrected on retry"}
              </span>
            </div>
            <p className="summary-text"><WithIds text={rep.summary} /></p>
            <h3>Recommended actions <span className="muted small">(proposals, need human approval)</span></h3>
            <ul className="actions-list">
              {rep.recommended_actions.map((a, i) => <li key={i}><WithIds text={a} /></li>)}
            </ul>
          </div>

          <div className="grid-cards">
            <div className="card">
              <h2>1. Triage</h2>
              <p><b className={`verdict verdict-${rep.triage.verdict}`}>{rep.triage.verdict}</b> · priority {rep.triage.priority}</p>
              <Confidence value={rep.triage.confidence} />
              <p className="small">{rep.triage.reasoning}</p>
            </div>

            <div className="card">
              <h2>2. ATT&amp;CK mapping</h2>
              <p>{rep.attack_mapping.techniques.length ? rep.attack_mapping.techniques.map((t) => <span key={t} className="idchip">{t}</span>) : <span className="muted">No technique (benign)</span>}
                {rep.attack_mapping.tactic && <span className="muted"> · tactic: {rep.attack_mapping.tactic}</span>}</p>
              <Confidence value={rep.attack_mapping.confidence} />
              <Citations items={rep.attack_mapping.citations} />
            </div>

            <div className="card">
              <h2>3. Threat intelligence</h2>
              <p className="small">Indicator: <span className="mono">{rep.threat_intel.indicator}</span> · reputation: <b>{rep.threat_intel.reputation}</b></p>
              {rep.threat_intel.campaign
                ? <p className="small">{rep.threat_intel.campaign}<br /><span className="muted">Context only: these groups are documented using the technique. This is not attribution.</span></p>
                : <p className="muted small">No documented groups for these techniques.</p>}
              <Confidence value={rep.threat_intel.confidence} />
              <Citations items={rep.threat_intel.citations} />
            </div>

            <div className="card">
              <h2>4. Vulnerabilities</h2>
              <p className="small">Asset <span className="mono">{rep.vulnerability.asset}</span> · patch status: <b>{rep.vulnerability.patch_status}</b>
                {rep.vulnerability.max_cvss != null && <> · max CVSS <b>{rep.vulnerability.max_cvss}</b></>}</p>
              <p className="muted small">Matched by product name, not installed version: potentially applicable CVEs.</p>
              <Citations items={rep.vulnerability.citations} />
            </div>

            <div className="card wide">
              <h2>5. Risk and compliance</h2>
              <p><RiskBadge risk={rep.risk.score} /> <span className="muted">decision path:</span> <b>{rep.risk.decision_path.replaceAll("_", " ")}</b>
                {rep.risk.escalate_to && <> <span className="muted">→ escalate to</span> <b>{rep.risk.escalate_to}</b></>}</p>
              <p className="small">{rep.risk.basis}</p>
              {rep.risk.compliance_flags.length > 0 && (
                <div className="flags">{rep.risk.compliance_flags.map((f) => <span key={f} className="flag">{f}</span>)}</div>
              )}
            </div>
          </div>

          <Trace trace={data.trace} />
        </>
      )}

      {rep && (
        <div className="card">
          <h2>Human decision</h2>
          {decidable ? (
            allowed ? (
              <>
                <p className="muted small">A <b>{inc.risk}</b>-risk incident can be decided by {ROLE_LABEL[needed]} or higher. Approving records your decision only; SentinelMesh does not execute actions itself.</p>
                <textarea placeholder="Optional note for the audit log" value={note} onChange={(e) => setNote(e.target.value)} />
                <div className="actions">
                  <button className="approve" disabled={deciding} onClick={() => decide("approve")}>Approve</button>
                  <button className="reject" disabled={deciding} onClick={() => decide("reject")}>Reject</button>
                </div>
              </>
            ) : (
              <p className="locked">🔒 A <b>{inc.risk}</b>-risk incident needs <b>{ROLE_LABEL[needed]}</b> or higher. You are signed in as {ROLE_LABEL[session.role]}.</p>
            )
          ) : (
            <p className="muted">This incident is already {inc.status}.</p>
          )}
          {data.decisions.length > 0 && (
            <ul className="decisions">
              {data.decisions.map((d, i) => (
                <li key={i}><b className={d.decision === "approve" ? "yes" : "no"}>{d.decision}</b> by {d.username} ({ROLE_LABEL[d.role]}) · {fmtTime(d.time)}{d.note && <> · “{d.note}”</>}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
