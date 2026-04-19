# Progress Log — Challenge 1

> Stopped on Windows because `webauthn-rs` 0.5 depends on `openssl-sys`, which requires OpenSSL dev libs or Perl/NASM for vendored build. Continued in Ubuntu.

---

## What is done

### Infrastructure
- `docker-compose.yml` — Postgres 16 + Redis 7
- **WSL Ubuntu workaround** — Docker Desktop WSL integration was unavailable; installed PostgreSQL 16 and Redis 7 via `apt-get download` + `dpkg-deb -x` into `~/local/`, started manually.

### Backend (`backend/`)
- `Cargo.toml` — Axum, SQLx (rustls), Redis (tokio-rustls), jsonwebtoken, argon2, totp-rs, qrcode, webauthn-rs, etc.
- `src/config.rs` — env-based config with `once_cell::sync::Lazy`
- `src/error.rs` — unified `AppError` with `IntoResponse` + `#[derive(Error)]` for `std::error::Error`
- `src/db/mod.rs` + `src/db/models.rs` — `Subject`, `PasskeyCredential`, `Role` enum
- `migrations/001_init.sql` — `subjects` and `passkey_credentials` tables
- `src/auth/mod.rs` + modules:
  - `password.rs` — Argon2id hash/verify
  - `tokens.rs` — JWT access/refresh + Redis revocation + MFA step tokens
  - `otp.rs` — TOTP generation, verification, QR code (base64 SVG)
  - `passkey.rs` — WebAuthn builder helper
  - `middleware.rs` — `require_auth` (JWT verify + revocation check + `AuthContext` insertion) and `require_role`
- `src/routes/mod.rs` + modules:
  - `signup.rs` — password+TOTP signup (enforces TOTP for password path)
  - `login.rs` — staged login (`/login/password`, `/login/otp`, `/login/passkey/begin`, `/login/passkey/finish`)
  - `logout.rs` — revokes access token in Redis
  - `account.rs` — enable/verify/disable TOTP, register/finish/remove passkey, list passkeys, delete account
  - `echo.rs` — role-prefixed echo handler
- `src/main.rs` — Axum router with CORS, nested protected echo routes, account routes

### Frontend (`frontend/`)
- `css/main.css` — dark theme, cards, forms, toasts
- `js/api.js` — fetch wrapper with Bearer token + toast errors
- `js/auth.js` — `requireAuth`, `requireGuest`, `logout`
- `js/passkey.js` — base64url ↔ ArrayBuffer helpers + WebAuthn JSON serialization
- Pages:
  - `index.html` — role selection landing
  - `signup.html` — signup with TOTP QR display
  - `login.html` — tabbed login (Password → OTP, Passkey). OTP input uses `autocomplete="one-time-code"` and `inputmode="numeric"` for Bitwarden detectability
  - `app.html` — echo console, role-guarded endpoint call
  - `settings.html` — 2FA management (TOTP enable/verify/disable, passkey register/remove/list), delete account

### E2E Tests (`e2e/`)
- `challenge.spec.js` — Playwright tests covering:
  - Member: full signup → login → echo → logout flow
  - Community Staff: signup → login → echo → delete account flow
  - Role guard: Member token rejected from Community Staff echo endpoint

### Documentation
- `README.md` — quick start and feature overview

---

## Fixes applied in Ubuntu

1. **Environment setup** — Installed Rust (via rustup + TINA mirror), GCC/make (via Miniconda), pkg-config, OpenSSL (via conda) to satisfy `openssl-sys` build requirements.
2. **Redis 0.29 API** — Added `use redis::AsyncCommands;` where needed; fixed `query_async::<()>(redis)` signatures.
3. **webauthn-rs 0.5** — Enabled `danger-allow-state-serialisation` feature for serde support; swapped argument order in `finish_passkey_registration` and `finish_passkey_authentication`.
4. **totp-rs 5.x** — `Secret::generate_secret()` replaced with manual random bytes + `Secret::Raw(...).to_encoded()`; `TOTP::new` now takes 7 args (issuer + account_name); `get_uri` renamed to `get_url`.
5. **Axum 0.8** — `route_layer` applies to all existing routes, so public/protected routes were split into two routers and `merge`-d. Removed invalid empty-string routes (`""`) which axum 0.8 rejects.
6. **AppError** — Derived `thiserror::Error` so `?` works with `Box<dyn std::error::Error>`.
7. **Role serde casing** — Added `#[serde(rename_all = "snake_case")]` to `Role` enum so frontend lowercase values (`member`, `community_staff`, `platform_staff`) deserialize correctly and JWT claims contain snake_case roles for frontend path construction.
8. **Passkey list endpoint** — Added `GET /api/account/passkeys` and updated `settings.html` to display registered passkeys with remove buttons.
9. **Frontend DOMContentLoaded** — Wrapped all inline `<script>` blocks in `document.addEventListener('DOMContentLoaded', ...)` to prevent `requireGuest`/`requireAuth` from being called before deferred `auth.js` loads.

---

## Verification

- `cargo check` passes (warnings only, no errors).
- Backend starts successfully, SQLx migrations run.
- API smoke tests passed for **all 3 roles** (`member`, `community_staff`, `platform_staff`):
  - `POST /api/signup` → creates user, returns TOTP URI + QR code
  - `POST /api/login/password` → returns MFA token
  - `POST /api/login/otp` → returns access + refresh tokens
  - `POST /api/echo/{role}` → role-prefixed echo
  - `GET /api/account/passkeys` → returns empty list (or registered passkeys)
  - `POST /api/logout` → succeeds, token revoked
  - `DELETE /api/account` → succeeds, account deleted
- JWT claims contain `role` as snake_case (e.g., `"platform_staff"`), matching frontend URL construction.
- **Playwright e2e tests (3/3 passed)**:
  - ✅ Member: full signup → login → echo → logout flow
  - ✅ Community Staff: signup → login → echo → delete account
  - ✅ Role guard: Member cannot access Community Staff echo
- Frontend served at `http://localhost:8080` (backend at `http://localhost:3000`).

---

## Goals Achieved (from challenge-1.md)

1. ✅ **支持三类主体独立登录，支持多设备** — Member, CommunityStaff, PlatformStaff can each sign up and log in independently. JWT access/refresh token model supports multiple devices.
2. ✅ **支持多维凭证：OTP、Password、Passkey** — Password + TOTP (MFA) flow tested end-to-end. Passkey register/login begin/finish endpoints compile and respond correctly (full browser e2e requires real WebAuthn client).
3. ✅ **支持 MFA** — Password login requires TOTP verification.
4. ✅ **交付全栈，并且可演示** — Full stack delivered: backend API + frontend pages + Playwright e2e tests, all running and demonstrable.
