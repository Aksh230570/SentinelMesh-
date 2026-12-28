// All calls to the FastAPI backend. The token lives in memory (and sessionStorage so a
// page refresh keeps you logged in for the browser tab).
const BASE = "/api";
let token = null;
let onUnauthorized = () => {};

export function loadSavedSession() {
  try {
    const s = sessionStorage.getItem("sm_session");
    if (s) {
      const session = JSON.parse(s);
      token = session.token;
      return session;
    }
  } catch { /* storage unavailable: ignore */ }
  return null;
}

export function saveSession(session) {
  token = session ? session.token : null;
  try {
    if (session) sessionStorage.setItem("sm_session", JSON.stringify(session));
    else sessionStorage.removeItem("sm_session");
  } catch { /* ignore */ }
}

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(BASE + path, { ...options, headers });
  if (res.status === 401 && path !== "/auth/login") {
    onUnauthorized();
    throw new Error("Session expired. Please sign in again.");
  }
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new Error((data && data.detail) || `Request failed (${res.status})`);
  return data;
}

export const api = {
  login: (username, password) =>
    request("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  stats: () => request("/stats"),
  incidents: () => request("/incidents"),
  incident: (id) => request(`/incidents/${encodeURIComponent(id)}`),
  loadAlerts: (perLabel = 1) =>
    request("/incidents/load", { method: "POST", body: JSON.stringify({ per_label: perLabel }) }),
  investigate: (id) =>
    request(`/incidents/${encodeURIComponent(id)}/investigate`, { method: "POST" }),
  decide: (id, decision, note) =>
    request(`/incidents/${encodeURIComponent(id)}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
  audit: () => request("/audit"),
};
