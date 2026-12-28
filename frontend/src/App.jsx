import React, { useEffect, useState } from "react";
import { api, loadSavedSession, saveSession, setUnauthorizedHandler } from "./api.js";
import { ROLE_LABEL } from "./util.jsx";
import Login from "./pages/Login.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Incident from "./pages/Incident.jsx";
import Audit from "./pages/Audit.jsx";

export default function App() {
  const [session, setSession] = useState(() => loadSavedSession());
  const [page, setPage] = useState({ name: "queue" });

  useEffect(() => {
    setUnauthorizedHandler(() => { saveSession(null); setSession(null); });
  }, []);

  function onLogin(s) {
    saveSession(s);
    setSession(s);
    setPage({ name: "queue" });
  }
  function logout() {
    saveSession(null);
    setSession(null);
  }

  if (!session) return <Login onLogin={onLogin} />;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand" onClick={() => setPage({ name: "queue" })}>
          <span className="logo">◈</span> SentinelMesh
          <span className="tagline">Multi-agent security operations</span>
        </div>
        <nav>
          <button className={page.name === "queue" || page.name === "incident" ? "nav active" : "nav"}
                  onClick={() => setPage({ name: "queue" })}>Incidents</button>
          {session.role === "soc_manager" && (
            <button className={page.name === "audit" ? "nav active" : "nav"}
                    onClick={() => setPage({ name: "audit" })}>Audit log</button>
          )}
        </nav>
        <div className="userbox">
          <span className="who">{session.username}</span>
          <span className="role">{ROLE_LABEL[session.role] || session.role}</span>
          <button className="ghost" onClick={logout}>Sign out</button>
        </div>
      </header>
      <main>
        {page.name === "queue" && <Dashboard session={session} onOpen={(id) => setPage({ name: "incident", id })} />}
        {page.name === "incident" && <Incident id={page.id} session={session} onBack={() => setPage({ name: "queue" })} />}
        {page.name === "audit" && <Audit />}
      </main>
    </div>
  );
}
