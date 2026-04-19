// Small router guard: redirect if not logged in / logged in
function requireAuth() {
  if (!localStorage.getItem("access_token")) {
    location.href = "login.html";
  }
}
function requireGuest() {
  if (localStorage.getItem("access_token")) {
    location.href = "app.html";
  }
}

function logout() {
  api("/api/logout", { method: "POST" })
    .then(() => {
      localStorage.removeItem("access_token");
      localStorage.removeItem("refresh_token");
      location.href = "index.html";
    })
    .catch(() => {
      localStorage.removeItem("access_token");
      localStorage.removeItem("refresh_token");
      location.href = "index.html";
    });
}

window.requireAuth = requireAuth;
window.requireGuest = requireGuest;
window.logout = logout;
