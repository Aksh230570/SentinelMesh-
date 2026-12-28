import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { fmtTime, ROLE_LABEL } from "../util.jsx";

export default function Audit() {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    api.audit().then(setRows).catch((e) => setError(e.message));
  }, []);

  return (
    <div>
      <h1>Audit log</h1>
      <p className="muted">Every login, investigation, approval, rejection and denied attempt, with role and time. Visible to the SOC manager only.</p>
      {error && <div className="error">{error}</div>}
      <div className="card">
        <table>
          <thead><tr><th>Time</th><th>User</th><th>Role</th><th>Action</th><th>Incident</th><th>Detail</th></tr></thead>
          <tbody>
            {rows.map((a, i) => (
              <tr key={i}>
                <td className="mono">{fmtTime(a.time)}</td>
                <td>{a.username}</td>
                <td>{ROLE_LABEL[a.role] || a.role}</td>
                <td><span className={`action action-${a.action}`}>{a.action}</span></td>
                <td className="mono">{a.incident_id || ""}</td>
                <td className="summary">{a.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && !error && <p className="empty">No entries yet.</p>}
      </div>
    </div>
  );
}
