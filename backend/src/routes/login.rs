use axum::{extract::State, Json};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::auth::{
    otp::verify_totp,
    passkey::build_webauthn,
    password::verify_password,
    tokens::{
        delete_mfa_token, generate_mfa_token, generate_refresh_token, get_mfa_token_subject,
        issue_access_token, store_mfa_token, store_refresh_token,
    },
};
use crate::db::models::{PasskeyCredential, Subject};
use crate::error::AppError;
use crate::AppState;

#[derive(Deserialize)]
pub struct PasswordLoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct PasswordLoginResponse {
    pub mfa_required: bool,
    pub mfa_token: Option<String>,
}

pub async fn login_password(
    State(state): State<AppState>,
    Json(payload): Json<PasswordLoginRequest>,
) -> Result<Json<PasswordLoginResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE email = $1",
    )
    .bind(&payload.email)
    .fetch_one(&state.db)
    .await
    .map_err(|_| AppError::Unauthorized("Invalid credentials".into()))?;

    let hash = subject
        .password_hash
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("Invalid credentials".into()))?;
    if !verify_password(&payload.password, hash)? {
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    }

    // If TOTP is configured, require MFA step
    if subject.totp_secret.is_some() {
        let mfa_token = generate_mfa_token();
        let mut redis = state.redis.clone();
        store_mfa_token(&mut redis, &mfa_token, subject.id).await?;
        Ok(Json(PasswordLoginResponse {
            mfa_required: true,
            mfa_token: Some(mfa_token),
        }))
    } else {
        // No TOTP configured: immediate tokens (only valid if passkey-only, which shouldn't happen here)
        let access = issue_access_token(subject.id, subject.role)?;
        let refresh = generate_refresh_token();
        let mut redis = state.redis.clone();
        store_refresh_token(&mut redis, &refresh, subject.id).await?;
        Ok(Json(PasswordLoginResponse {
            mfa_required: false,
            mfa_token: None,
        }))
    }
}

#[derive(Deserialize)]
pub struct OtpLoginRequest {
    pub mfa_token: String,
    pub code: String,
}

#[derive(Serialize)]
pub struct TokenPairResponse {
    pub access_token: String,
    pub refresh_token: String,
}

pub async fn login_otp(
    State(state): State<AppState>,
    Json(payload): Json<OtpLoginRequest>,
) -> Result<Json<TokenPairResponse>, AppError> {
    let mut redis = state.redis.clone();
    let subject_id = get_mfa_token_subject(&mut redis, &payload.mfa_token)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid or expired MFA token".into()))?;

    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(subject_id)
    .fetch_one(&state.db)
    .await?;

    let secret = subject
        .totp_secret
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("TOTP not configured".into()))?;

    if !verify_totp(secret, &payload.code)? {
        return Err(AppError::Unauthorized("Invalid OTP code".into()));
    }

    delete_mfa_token(&mut redis, &payload.mfa_token).await?;

    let access = issue_access_token(subject.id, subject.role)?;
    let refresh = generate_refresh_token();
    store_refresh_token(&mut redis, &refresh, subject.id).await?;

    Ok(Json(TokenPairResponse {
        access_token: access,
        refresh_token: refresh,
    }))
}

// Passkey login
#[derive(Deserialize)]
pub struct PasskeyBeginRequest {
    pub email: String,
}

#[derive(Serialize)]
pub struct PasskeyBeginResponse {
    pub challenge_id: String,
    pub options: serde_json::Value,
}

pub async fn login_passkey_begin(
    State(state): State<AppState>,
    Json(payload): Json<PasskeyBeginRequest>,
) -> Result<Json<PasskeyBeginResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE email = $1",
    )
    .bind(&payload.email)
    .fetch_one(&state.db)
    .await
    .map_err(|_| AppError::Unauthorized("Invalid credentials".into()))?;

    let creds: Vec<PasskeyCredential> = sqlx::query_as(
        "SELECT id, subject_id, credential_id, passkey_json, created_at FROM passkey_credentials WHERE subject_id = $1"
    )
    .bind(subject.id)
    .fetch_all(&state.db)
    .await?;

    if creds.is_empty() {
        return Err(AppError::Unauthorized("No passkey registered".into()));
    }

    let passkeys: Vec<Passkey> = creds
        .into_iter()
        .map(|c| {
            serde_json::from_str(&c.passkey_json)
                .map_err(|e| AppError::Internal(e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let wan = build_webauthn()?;
    let (rcr, auth_state) = wan
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let challenge_id = Uuid::new_v4().to_string();
    let state_json = serde_json::to_string(&auth_state).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut redis = state.redis.clone();
    redis::cmd("SET")
        .arg(format!("passkey_auth:{}", challenge_id))
        .arg(&state_json)
        .arg("EX")
        .arg(5 * 60)
        .query_async::<()>(&mut redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let options = serde_json::to_value(&rcr).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(PasskeyBeginResponse {
        challenge_id,
        options,
    }))
}

#[derive(Deserialize)]
pub struct PasskeyFinishRequest {
    pub challenge_id: String,
    pub response: serde_json::Value,
}

pub async fn login_passkey_finish(
    State(state): State<AppState>,
    Json(payload): Json<PasskeyFinishRequest>,
) -> Result<Json<TokenPairResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("passkey_auth:{}", payload.challenge_id);
    let state_json: Option<String> = redis
        .get(&key)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let state_json = state_json.ok_or_else(|| AppError::Unauthorized("Challenge expired".into()))?;
    let auth_state: PasskeyAuthentication =
        serde_json::from_str(&state_json).map_err(|e| AppError::Internal(e.to_string()))?;

    let cred: PublicKeyCredential =
        serde_json::from_value(payload.response).map_err(|e| AppError::BadRequest(e.to_string()))?;

    let wan = build_webauthn()?;
    wan.finish_passkey_authentication(&cred, &auth_state)
        .map_err(|e| AppError::Unauthorized(e.to_string()))?;

    redis.del::<_, ()>(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;

    // Need subject id from the auth_state/cred. Since webauthn-rs doesn't return it directly,
    // we can look up by credential_id from the response.
    let credential_id = general_purpose::STANDARD.encode(cred.raw_id.as_ref());
    let pk_cred: PasskeyCredential = sqlx::query_as(
        "SELECT id, subject_id, credential_id, passkey_json, created_at FROM passkey_credentials WHERE credential_id = $1"
    )
    .bind(&credential_id)
    .fetch_one(&state.db)
    .await
    .map_err(|_| AppError::Unauthorized("Credential not found".into()))?;

    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(pk_cred.subject_id)
    .fetch_one(&state.db)
    .await?;

    let access = issue_access_token(subject.id, subject.role)?;
    let refresh = generate_refresh_token();
    store_refresh_token(&mut redis, &refresh, subject.id).await?;

    Ok(Json(TokenPairResponse {
        access_token: access,
        refresh_token: refresh,
    }))
}
