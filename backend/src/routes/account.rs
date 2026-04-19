use axum::{extract::Extension, extract::State, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::auth::{
    middleware::AuthContext,
    otp::{build_totp, generate_totp_secret, qr_code_base64, verify_totp},
    tokens::redis_set_ex,
};
use redis::AsyncCommands;
use crate::db::{count_passkeys, find_subject_by_id};
use crate::db::models::Subject;
use crate::error::AppError;
use crate::routes::MessageResponse;
use crate::AppState;
use base64::{Engine as _, engine::general_purpose};

fn count_factors(subject: &Subject, passkey_count: i64) -> u8 {
    let has_password = subject.password_hash.is_some() as u8;
    let has_totp = subject.totp_secret.is_some() as u8;
    let has_passkey = (passkey_count > 0) as u8;
    has_password + has_totp + has_passkey
}

#[derive(Serialize)]
pub struct MeResponse {
    pub id: String,
    pub email: String,
    pub role: String,
    pub totp_enabled: bool,
    pub passkey_count: i64,
}

pub async fn me(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<MeResponse>, AppError> {
    let subject = find_subject_by_id(&state.db, ctx.subject_id).await?;
    let passkey_count = count_passkeys(&state.db, ctx.subject_id).await?;

    Ok(Json(MeResponse {
        id: subject.id.to_string(),
        email: subject.email,
        role: subject.role.as_str().to_string(),
        totp_enabled: subject.totp_secret.is_some(),
        passkey_count,
    }))
}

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
    let subject = find_subject_by_id(&state.db, ctx.subject_id).await?;

    if subject.totp_secret.is_some() {
        return Err(AppError::BadRequest("TOTP already enabled".into()));
    }

    let secret = generate_totp_secret();
    let totp = build_totp(&secret, Some("Challenge1".to_string()), subject.email.clone())?;
    let uri = totp.get_url();
    let qr = qr_code_base64(&totp)?;

    let mut redis = state.redis.clone();
    redis_set_ex(
        &mut redis,
        &format!("totp_pending:{}", ctx.subject_id),
        &secret,
        10 * 60,
    ).await?;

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

pub async fn verify_totp_endpoint(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<VerifyTotpRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("totp_pending:{}", ctx.subject_id);
    let secret: Option<String> = redis.get(&key).await?;
    let secret = secret.ok_or_else(|| AppError::BadRequest("TOTP setup expired".into()))?;

    if !verify_totp(&secret, &payload.code)? {
        return Err(AppError::BadRequest("Invalid TOTP code".into()));
    }

    sqlx::query("UPDATE subjects SET totp_secret = $1 WHERE id = $2")
        .bind(&secret)
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    redis.del::<_, ()>(&key).await?;

    Ok(Json(MessageResponse {
        message: "TOTP enabled successfully".into(),
    }))
}

pub async fn disable_totp(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<MessageResponse>, AppError> {
    let subject = find_subject_by_id(&state.db, ctx.subject_id).await?;
    let passkey_count = count_passkeys(&state.db, ctx.subject_id).await?;

    let factors = count_factors(&subject, passkey_count);
    if factors < 2 {
        return Err(AppError::BadRequest(
            "Cannot disable TOTP: at least 2 factors required".into(),
        ));
    }

    let has_totp = subject.totp_secret.is_some();
    let has_passkey = passkey_count > 0;

    if has_totp && !has_passkey && factors == 2 {
        return Err(AppError::BadRequest(
            "Cannot disable TOTP: you would be left with only a password. Add a passkey first.".into(),
        ));
    }

    sqlx::query("UPDATE subjects SET totp_secret = NULL WHERE id = $1")
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    Ok(Json(MessageResponse {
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
    let subject = find_subject_by_id(&state.db, ctx.subject_id).await?;

    let wan = &state.webauthn;
    let (ccr, reg_state) = wan
        .start_passkey_registration(
            ctx.subject_id,
            &subject.email,
            &subject.email,
            None,
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let challenge_id = Uuid::new_v4().to_string();
    let state_json = serde_json::to_string(&reg_state).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut redis = state.redis.clone();
    redis_set_ex(
        &mut redis,
        &format!("passkey_reg:{}", challenge_id),
        &state_json,
        5 * 60,
    ).await?;

    redis_set_ex(
        &mut redis,
        &format!("passkey_reg_user:{}", challenge_id),
        &general_purpose::STANDARD.encode(ctx.subject_id.as_bytes()),
        5 * 60,
    ).await?;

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

pub async fn register_passkey_finish(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<PasskeyRegisterFinishRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("passkey_reg:{}", payload.challenge_id);
    let state_json: Option<String> = redis.get(&key).await?;
    let state_json = state_json.ok_or_else(|| AppError::BadRequest("Challenge expired".into()))?;
    let reg_state: PasskeyRegistration =
        serde_json::from_str(&state_json).map_err(|e| AppError::Internal(e.to_string()))?;

    let response: RegisterPublicKeyCredential =
        serde_json::from_value(payload.response).map_err(|e| AppError::BadRequest(e.to_string()))?;

    let wan = &state.webauthn;
    let passkey = wan
        .finish_passkey_registration(&response, &reg_state)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    let credential_id = general_purpose::STANDARD.encode(response.raw_id.as_ref());
    let passkey_json = serde_json::to_string(&passkey).map_err(|e| AppError::Internal(e.to_string()))?;

    sqlx::query(
        "INSERT INTO passkey_credentials (subject_id, credential_id, passkey_json) VALUES ($1, $2, $3)",
    )
    .bind(ctx.subject_id)
    .bind(&credential_id)
    .bind(&passkey_json)
    .execute(&state.db)
    .await?;

    redis.del::<_, ()>(&key).await?;
    redis.del::<_, ()>(format!("passkey_reg_user:{}", payload.challenge_id)).await?;

    Ok(Json(MessageResponse {
        message: "Passkey registered successfully".into(),
    }))
}

#[derive(Deserialize)]
pub struct RemovePasskeyRequest {
    pub credential_id: String,
}

pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<RemovePasskeyRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let subject = find_subject_by_id(&state.db, ctx.subject_id).await?;
    let passkey_count = count_passkeys(&state.db, ctx.subject_id).await?;

    let has_password = subject.password_hash.is_some();
    let has_totp = subject.totp_secret.is_some();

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

    Ok(Json(MessageResponse {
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

pub async fn delete_account(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<MessageResponse>, AppError> {
    // Revoke current access token
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp() as usize;
    let ttl = ctx.exp.saturating_sub(now);
    if ttl > 0 {
        crate::auth::tokens::revoke_access_token(&mut redis, &ctx.jti, ttl).await?;
    }

    sqlx::query("DELETE FROM subjects WHERE id = $1")
        .bind(ctx.subject_id)
        .execute(&state.db)
        .await?;

    Ok(Json(MessageResponse {
        message: "Account deleted".into(),
    }))
}
