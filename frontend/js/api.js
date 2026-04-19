const API_BASE = "http://localhost:3000";

async function api(path, opts = {}) {
  const url = `${API_BASE}${path}`;
  const token = localStorage.getItem("access_token");
  const headers = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...opts.headers,
  };
  let res = await fetch(url, { ...opts, headers });

  // Try refresh on 401 for non-refresh requests
  if (res.status === 401 && token && !path.includes("/refresh")) {
    const refreshToken = localStorage.getItem("refresh_token");
    if (refreshToken) {
      try {
        const refreshRes = await fetch(`${API_BASE}/api/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
        if (refreshRes.ok) {
          const data = await refreshRes.json();
          localStorage.setItem("access_token", data.access_token);
          localStorage.setItem("refresh_token", data.refresh_token);
          headers.Authorization = `Bearer ${data.access_token}`;
          res = await fetch(url, { ...opts, headers });
        }
      } catch {
        // Refresh failed, fall through to error handling
      }
    }
  }

  let body = null;
  const text = await res.text();
  if (text) {
    try { body = JSON.parse(text); } catch { body = { error: text }; }
  }
  if (!res.ok) {
    const err = new Error(body?.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return body;
}

function showToast(message, type = "error") {
  const t = document.createElement("div");
  t.className = `toast ${type}`;
  t.textContent = message;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3000);
}

window.api = api;
window.showToast = showToast;
