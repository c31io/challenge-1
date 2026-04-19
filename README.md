# Challenge 1 — Multi-Subject Auth & Echo

A full-stack demonstration of multi-subject authentication with role-guarded echo functionality.

## Stack

- **Backend**: Rust (Axum) + Postgres + Redis
- **Frontend**: Vanilla JS, HTML, CSS
- **Auth**: JWT-style distributed tokens (access + refresh), Argon2 passwords, TOTP (OTP), Passkey (WebAuthn)
- **2FA**: Mandatory except when using Passkey. Frontend OTP inputs use `autocomplete="one-time-code"` for Bitwarden detection.

## Quick Start

### 1. Start Postgres & Redis

```bash
docker compose up -d
```

### 2. Run the Backend

```bash
cd backend
cp .env.example .env
cargo run
```

The backend listens on `http://localhost:3000`.

### 3. Serve the Frontend

You can use any static file server, for example:

```bash
cd frontend
python -m http.server 8080
```

Then open `http://localhost:8080`.

## Features

- **Three independent roles**: Member, Community Staff, Platform Staff
- **Sign up**: Password + TOTP required (enforces at least 2 factors)
- **Log in**:
  - Password → TOTP challenge → tokens
  - Passkey → immediate tokens
- **Role-guarded echo**: each role hits its own `/api/echo/{role}` endpoint
- **Account management**: change 2FA (enable/disable TOTP, register/remove Passkey), delete account
- **Distributed auth**: short-lived JWT access tokens, long-lived refresh tokens in Redis, token revocation on logout

## Project Structure

```
challenge-1/
├── backend/         # Rust Axum API
├── frontend/        # Vanilla JS static pages
├── docker-compose.yml
└── README.md
```
