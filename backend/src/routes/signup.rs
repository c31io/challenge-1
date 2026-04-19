use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::otp::{build_totp, generate_totp_secret, qr_code_base64};
use crate::auth::password::hash_password;
use crate::db::models::{Role, Subject};
use crate::error::AppError;
use crate::AppState;

#[derive(Deserialize)]
pub struct SignupRequest {
    pub role: Role,
    pub email: String,
    pub password: String,
    pub enable_totp: bool,
}

#[derive(Serialize)]
pub struct SignupResponse {
    pub subject_id: Uuid,
    pub totp_uri: Option<String>,
    pub totp_qr_base64: Option<String>,
    pub message: String,
}

pub async fn signup(
    State(state): State<AppState>,
    Json(payload): Json<SignupRequest>,
) -> Result<Json<SignupResponse>, AppError> {
    let email = payload.email.to_lowercase().trim().to_string();

    if email.is_empty() || payload.password.len() < 6 {
        return Err(AppError::BadRequest("Invalid email or password too short".into()));
    }

    let password_hash = hash_password(&payload.password)?;

    let mut totp_secret: Option<String> = None;
    let mut totp_uri: Option<String> = None;
    let mut totp_qr_base64: Option<String> = None;

    if payload.enable_totp {
        let secret = generate_totp_secret();
        let totp = build_totp(&secret, Some("Challenge1".to_string()), email.clone())?;
        totp_uri = Some(totp.get_url());
        totp_qr_base64 = Some(qr_code_base64(&totp)?);
        totp_secret = Some(secret);
    }

    if !payload.enable_totp {
        return Err(AppError::BadRequest(
            "You must enable TOTP during signup (or use passkey-only flow later).".into(),
        ));
    }

    let subject: Subject = sqlx::query_as(
        r#"
        INSERT INTO subjects (role, email, password_hash, totp_secret)
        VALUES ($1, $2, $3, $4)
        RETURNING id, role, email, password_hash, totp_secret, created_at
        "#,
    )
    .bind(&payload.role)
    .bind(&email)
    .bind(&password_hash)
    .bind(&totp_secret)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(SignupResponse {
        subject_id: subject.id,
        totp_uri,
        totp_qr_base64,
        message: "Signup successful. Scan the QR code with your authenticator app.".into(),
    }))
}
