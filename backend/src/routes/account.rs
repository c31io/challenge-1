use axum::{extract::Extension, extract::State, Json};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::auth::{
    middleware::AuthContext,
    otp::{build_totp, generate_totp_secret, qr_code_base64, verify_totp},
    passkey::build_webauthn,
    tokens::{
        delete_refresh_token, generate_refresh_token, get_refresh_token_subject, issue_access_token,
        store_refresh_token,
    },
};
use crate::db::models::{PasskeyCredential, Role, Subject};
use crate::error::AppError;
use crate::AppState;
use base64::{Engine as _, engine::general_purpose};

// Enable TOTP
#[derive(Serialize)]
pub struct EnableTotpResponse {
    pub secret: String,
    pub uri: String,
    pub qr_base64: String,
}

pub async fn enable_totp(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<EnableTotpResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    if subject.totp_secret.is_some() {
        return Err(AppError::BadRequest("TOTP already enabled".into()));
    }

    let secret = generate_totp_secret();
    let totp = build_totp(&secret, Some("Challenge1".to_string()), subject.email.clone())?;
    let uri = totp.get_url();
    let qr = qr_code_base64(&totp)?;

    // Store pending secret in redis until verified
    let mut redis = state.redis.clone();
    redis::cmd("SET")
        .arg(format!("totp_pending:{}", ctx.subject_id))
        .arg(&secret)
        .arg("EX")
        .arg(10 * 60)
        .query_async::<()>(&mut redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(EnableTotpResponse {
        secret,
        uri,
        qr_base64: qr,
    }))
}

#[derive(Deserialize)]
pub struct VerifyTotpRequest {
    pub code: String,
}

#[derive(Serialize)]
pub struct VerifyTotpResponse {
    pub message: String,
}

pub async fn verify_totp_endpoint(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<VerifyTotpRequest>,
) -> Result<Json<VerifyTotpResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("totp_pending:{}", ctx.subject_id);
    let secret: Option<String> = redis
        .get(&key)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let secret = secret.ok_or_else(|| AppError::BadRequest("TOTP setup expired".into()))?;

    if !verify_totp(&secret, &payload.code)? {
        return Err(AppError::BadRequest("Invalid TOTP code".into()));
    }

    sqlx::query("UPDATE subjects SET totp_secret = $1 WHERE id = $2")
        .bind(&secret)
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    redis.del::<_, ()>(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(VerifyTotpResponse {
        message: "TOTP enabled successfully".into(),
    }))
}

#[derive(Serialize)]
pub struct DisableTotpResponse {
    pub message: String,
}

pub async fn disable_totp(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<DisableTotpResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    let passkey_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM passkey_credentials WHERE subject_id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    // Must retain at least 2 factors or passkey
    let has_password = subject.password_hash.is_some();
    let has_passkey = passkey_count > 0;
    let has_totp = subject.totp_secret.is_some();

    let factor_count = (has_password as u8) + (has_totp as u8) + (has_passkey as u8);
    if factor_count < 2 {
        return Err(AppError::BadRequest(
            "Cannot disable TOTP: at least 2 factors required".into(),
        ));
    }
    // If disabling totp and only password remains (no passkey), that's 1 factor -> not allowed
    if has_totp && !has_passkey && factor_count == 2 {
        // This means password + totp -> removing totp leaves only password
        return Err(AppError::BadRequest(
            "Cannot disable TOTP: you would be left with only a password. Add a passkey first.".into(),
        ));
    }

    sqlx::query("UPDATE subjects SET totp_secret = NULL WHERE id = $1")
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    Ok(Json(DisableTotpResponse {
        message: "TOTP disabled".into(),
    }))
}

// Passkey registration
#[derive(Serialize)]
pub struct PasskeyRegisterBeginResponse {
    pub challenge_id: String,
    pub options: serde_json::Value,
}

pub async fn register_passkey_begin(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<PasskeyRegisterBeginResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    let wan = build_webauthn()?;
    let user_id = Uuid::new_v4();
    let (ccr, reg_state) = wan
        .start_passkey_registration(
            user_id,
            &subject.email,
            &subject.email,
            None,
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let challenge_id = Uuid::new_v4().to_string();
    let state_json =
        serde_json::to_string(&reg_state).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut redis = state.redis.clone();
    redis::cmd("SET")
        .arg(format!("passkey_reg:{}", challenge_id))
        .arg(&state_json)
        .arg("EX")
        .arg(5 * 60)
        .query_async::<()>(&mut redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    // Also store mapping challenge_id -> subject_id and user_id for finish
    redis::cmd("SET")
        .arg(format!("passkey_reg_user:{}", challenge_id))
        .arg(general_purpose::STANDARD.encode(user_id.as_bytes()))
        .arg("EX")
        .arg(5 * 60)
        .query_async::<()>(&mut redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let options = serde_json::to_value(&ccr).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(PasskeyRegisterBeginResponse {
        challenge_id,
        options,
    }))
}

#[derive(Deserialize)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: String,
    pub response: serde_json::Value,
}

#[derive(Serialize)]
pub struct PasskeyRegisterFinishResponse {
    pub message: String,
}

pub async fn register_passkey_finish(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<PasskeyRegisterFinishRequest>,
) -> Result<Json<PasskeyRegisterFinishResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("passkey_reg:{}", payload.challenge_id);
    let state_json: Option<String> = redis
        .get(&key)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let state_json = state_json.ok_or_else(|| AppError::BadRequest("Challenge expired".into()))?;
    let reg_state: PasskeyRegistration =
        serde_json::from_str(&state_json).map_err(|e| AppError::Internal(e.to_string()))?;

    let response: RegisterPublicKeyCredential =
        serde_json::from_value(payload.response).map_err(|e| AppError::BadRequest(e.to_string()))?;

    let wan = build_webauthn()?;
    let passkey = wan
        .finish_passkey_registration(&response, &reg_state)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    let credential_id = general_purpose::STANDARD.encode(response.raw_id.as_ref());
    let passkey_json =
        serde_json::to_string(&passkey).map_err(|e| AppError::Internal(e.to_string()))?;

    sqlx::query(
        "INSERT INTO passkey_credentials (subject_id, credential_id, passkey_json) VALUES ($1, $2, $3)",
    )
    .bind(ctx.subject_id)
    .bind(&credential_id)
    .bind(&passkey_json)
    .execute(&state.db)
    .await?;

    redis.del::<_, ()>(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    redis
        .del::<_, ()>(format!("passkey_reg_user:{}", payload.challenge_id))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(PasskeyRegisterFinishResponse {
        message: "Passkey registered successfully".into(),
    }))
}

#[derive(Deserialize)]
pub struct RemovePasskeyRequest {
    pub credential_id: String,
}

#[derive(Serialize)]
pub struct RemovePasskeyResponse {
    pub message: String,
}

pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<RemovePasskeyRequest>,
) -> Result<Json<RemovePasskeyResponse>, AppError> {
    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    let passkey_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM passkey_credentials WHERE subject_id = $1",
    )
    .bind(ctx.subject_id)
    .fetch_one(&state.db)
    .await?;

    let has_password = subject.password_hash.is_some();
    let has_totp = subject.totp_secret.is_some();

    // Removing last passkey when only passkey existed would leave 0 factors.
    // Must have at least 2 factors total, or passkey must remain if it's the only factor.
    // Actually rule: at least 2 entries except for passkey.
    // If user has password + totp, removing passkey is fine (still 2 factors).
    // If user has only passkey (no password, no totp), that's okay per rule, but removing it would leave 0.
    if passkey_count <= 1 && !has_password && !has_totp {
        return Err(AppError::BadRequest(
            "Cannot remove last passkey without alternative credentials".into(),
        ));
    }

    sqlx::query(
        "DELETE FROM passkey_credentials WHERE subject_id = $1 AND credential_id = $2",
    )
    .bind(ctx.subject_id)
    .bind(&payload.credential_id)
    .execute(&state.db)
    .await?;

    Ok(Json(RemovePasskeyResponse {
        message: "Passkey removed".into(),
    }))
}

#[derive(Serialize)]
pub struct PasskeyListItem {
    pub credential_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize)]
pub struct ListPasskeysResponse {
    pub passkeys: Vec<PasskeyListItem>,
}

pub async fn list_passkeys(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<ListPasskeysResponse>, AppError> {
    let rows: Vec<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT credential_id, created_at FROM passkey_credentials WHERE subject_id = $1"
    )
    .bind(ctx.subject_id)
    .fetch_all(&state.db)
    .await?;

    let passkeys = rows.into_iter().map(|(credential_id, created_at)| PasskeyListItem {
        credential_id,
        created_at,
    }).collect();

    Ok(Json(ListPasskeysResponse { passkeys }))
}

// Delete account
#[derive(Serialize)]
pub struct DeleteAccountResponse {
    pub message: String,
}

pub async fn delete_account(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<DeleteAccountResponse>, AppError> {
    sqlx::query("DELETE FROM subjects WHERE id = $1")
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    Ok(Json(DeleteAccountResponse {
        message: "Account deleted".into(),
    }))
}
