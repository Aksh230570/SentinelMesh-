import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { RiskBadge, StatusBadge } from "../util.jsx";

const RISK_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function Kpi({ label, value, hint, tone }) {
  return (
    <div className="kpi card">
      <div className="kpi-label">{label}</div>
      <div className={`kpi-value ${tone || ""}`}>{value}</div>
      <div className="kpi-hint">{hint}</div>
    </div>
  );
}

export default function Dashboard({ session, onOpen }) {
  const [stats, setStats] = useState(null);
  const [rows, setRows] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("all");

  const refresh = useCallback(async () => {
    try {
      const [s, r] = await Promise.all([api.stats(), api.incidents()]);
      setStats(s);
      setRows(r);
      setError("");
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function load() {
    setBusy(true);
    try { await api.loadAlerts(1); await refresh(); } catch (e) { setError(e.message); }
    setBusy(false);
  }

  const canLoad = session.role !== undefined;
  const shown = rows
    .filter((r) => filter === "all" || r.status === filter)
    .sort((a, b) => (RISK_ORDER[a.risk] ?? 9) - (RISK_ORDER[b.risk] ?? 9));

  return (
    <div>
      <h1>Investigation queue</h1>
      <p className="muted">
        Real CSE-CIC-IDS2018 test flows, classified by the Random Forest and investigated by six agents.
        Highest risk first.
      </p>
      {error && <div className="error">{error}</div>}

      <div className="kpis">
        <Kpi label="Open incidents" value={stats ? stats.open : "–"} hint="New or awaiting a decision" />
        <Kpi label="Critical and open" value={stats ? stats.critical_open : "–"} hint="Needs the SOC manager" tone="crit" />
        <Kpi label="Awaiting approval" value={stats ? stats.awaiting_approval : "–"} hint="Human decision required" />
        <Kpi label="Median time to report"
             value={stats && stats.median_seconds_to_report != null ? `${stats.median_seconds_to_report}s` : "–"}
             hint="Alert to cited report" />
        <Kpi label="Closed as benign" value={stats ? stats.closed_as_benign : "–"} hint="Stopped by Triage" />
      </div>

      <div className="card">
        <div className="card-head">
          <h2>Incidents</h2>
          <div className="actions">
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="all">All statuses</option>
              <option value="new">New</option>
              <option value="investigated">Awaiting approval</option>
              <option value="closed_benign">Closed as benign</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
            </select>
            {canLoad && <button className="ghost" onClick={load} disabled={busy}>{busy ? "Loading…" : "Load real alerts"}</button>}
            <button className="ghost" onClick={refresh}>Refresh</button>
          </div>
        </div>
        {shown.length === 0 ? (
          <p className="empty">No incidents yet. Click <b>Load real alerts</b> to bring in flows from the dataset.</p>
        ) : (
          <table>
            <thead>
              <tr><th>Incident</th><th>What was observed</th><th>Host</th><th>ML prediction</th><th>Risk</th><th>Status</th></tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.id} onClick={() => onOpen(r.id)} className="row">
                  <td className="mono">{r.id}</td>
                  <td className="summary">{r.summary}</td>
                  <td className="mono">{r.host}</td>
                  <td>{r.ml_label} <span className="muted">({Math.round(r.ml_confidence * 100)}%)</span></td>
                  <td><RiskBadge risk={r.risk} /></td>
                  <td><StatusBadge status={r.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
