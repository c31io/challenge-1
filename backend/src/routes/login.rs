use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::auth::{
    otp::verify_totp,
    password::verify_password,
    tokens::{
        delete_mfa_token, generate_mfa_token, get_mfa_token_subject,
        issue_token_pair, store_mfa_token,
    },
};
use redis::AsyncCommands;
use crate::db::{find_passkey_by_credential_id, find_passkeys_by_subject, find_subject_by_email, find_subject_by_id};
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
    let email = payload.email.to_lowercase().trim().to_string();

    let subject = match find_subject_by_email(&state.db, &email).await {
        Ok(s) => s,
        Err(_) => {
            // Constant-time dummy verify to prevent user enumeration
            let _ = verify_password(
                &payload.password,
                "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$somehashvaluefortimingonly",
            );
            return Err(AppError::Unauthorized("Invalid credentials".into()));
        }
    };

    let hash = subject
        .password_hash
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("Invalid credentials".into()))?;
    if !verify_password(&payload.password, hash)? {
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    }

    if subject.totp_secret.is_some() {
        let mfa_token = generate_mfa_token();
        let mut redis = state.redis.clone();
        store_mfa_token(&mut redis, &mfa_token, subject.id).await?;
        Ok(Json(PasswordLoginResponse {
            mfa_required: true,
            mfa_token: Some(mfa_token),
        }))
    } else {
        // No TOTP: this shouldn't happen for password users (signup enforces TOTP)
        Err(AppError::Unauthorized("TOTP required for password login".into()))
    }
}

#[derive(Deserialize)]
pub struct OtpLoginRequest {
    pub mfa_token: String,
    pub code: String,
}

pub async fn login_otp(
    State(state): State<AppState>,
    Json(payload): Json<OtpLoginRequest>,
) -> Result<Json<crate::auth::tokens::TokenPairResponse>, AppError> {
    let mut redis = state.redis.clone();
    let subject_id = get_mfa_token_subject(&mut redis, &payload.mfa_token)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid or expired MFA token".into()))?;

    let subject = find_subject_by_id(&state.db, subject_id)
        .await
        .map_err(|_| AppError::Unauthorized("Invalid MFA token".into()))?;

    let secret = subject
        .totp_secret
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("TOTP not configured".into()))?;

    if !verify_totp(secret, &payload.code)? {
        return Err(AppError::Unauthorized("Invalid OTP code".into()));
    }

    delete_mfa_token(&mut redis, &payload.mfa_token).await?;

    let tokens = issue_token_pair(&mut redis, subject.id, subject.role).await?;
    Ok(Json(tokens))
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
    let email = payload.email.to_lowercase().trim().to_string();
    let subject = find_subject_by_email(&state.db, &email).await?;

    let creds = find_passkeys_by_subject(&state.db, subject.id).await?;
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

    let wan = &state.webauthn;
    let (rcr, auth_state) = wan
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let challenge_id = Uuid::new_v4().to_string();
    let state_json = serde_json::to_string(&auth_state).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut redis = state.redis.clone();
    crate::auth::tokens::redis_set_ex(
        &mut redis,
        &format!("passkey_auth:{}", challenge_id),
        &state_json,
        5 * 60,
    ).await?;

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
) -> Result<Json<crate::auth::tokens::TokenPairResponse>, AppError> {
    let mut redis = state.redis.clone();
    let key = format!("passkey_auth:{}", payload.challenge_id);
    let state_json: Option<String> = redis.get(&key).await?;
    let state_json = state_json.ok_or_else(|| AppError::Unauthorized("Challenge expired".into()))?;
    let auth_state: PasskeyAuthentication =
        serde_json::from_str(&state_json).map_err(|e| AppError::Internal(e.to_string()))?;

    let cred: PublicKeyCredential =
        serde_json::from_value(payload.response).map_err(|e| AppError::BadRequest(e.to_string()))?;

    let wan = &state.webauthn;
    wan.finish_passkey_authentication(&cred, &auth_state)
        .map_err(|e| AppError::Unauthorized(e.to_string()))?;

    redis.del::<_, ()>(&key).await?;

    let credential_id = general_purpose::STANDARD.encode(cred.raw_id.as_ref());
    let pk_cred = find_passkey_by_credential_id(&state.db, &credential_id).await?;
    let subject = find_subject_by_id(&state.db, pk_cred.subject_id)
        .await
        .map_err(|_| AppError::Unauthorized("Credential not found".into()))?;

    let tokens = issue_token_pair(&mut redis, subject.id, subject.role).await?;
    Ok(Json(tokens))
}
