use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::CONFIG;
use crate::db::models::Role;
use crate::error::AppError;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub role: Role,
    pub jti: String,
    pub exp: usize,
    pub iat: usize,
    pub token_type: String,
}

pub fn issue_access_token(subject_id: Uuid, role: Role) -> Result<String, AppError> {
    let now = Utc::now();
    let exp = now + Duration::minutes(15);
    let claims = Claims {
        sub: subject_id.to_string(),
        role,
        jti: Uuid::new_v4().to_string(),
        exp: exp.timestamp() as usize,
        iat: now.timestamp() as usize,
        token_type: "access".into(),
    };
    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(CONFIG.jwt_secret.as_bytes()),
    )?;
    Ok(token)
}

pub fn verify_access_token(token: &str) -> Result<Claims, AppError> {
    let validation = Validation::default();
    let decoded = decode::<Claims>(
        token,
        &DecodingKey::from_secret(CONFIG.jwt_secret.as_bytes()),
        &validation,
    )?;
    if decoded.claims.token_type != "access" {
        return Err(AppError::Unauthorized("Invalid token type".into()));
    }
    Ok(decoded.claims)
}

pub async fn revoke_access_token(
    redis: &mut redis::aio::MultiplexedConnection,
    jti: &str,
    expiry_secs: usize,
) -> Result<(), AppError> {
    let key = format!("revoked:{}", jti);
    redis::cmd("SET")
        .arg(&key)
        .arg("1")
        .arg("EX")
        .arg(expiry_secs)
        .query_async::<()>(redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

pub async fn is_token_revoked(
    redis: &mut redis::aio::MultiplexedConnection,
    jti: &str,
) -> Result<bool, AppError> {
    let key = format!("revoked:{}", jti);
    let exists: bool = redis.exists(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(exists)
}

pub fn generate_refresh_token() -> String {
    Uuid::new_v4().to_string()
}

pub async fn store_refresh_token(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
    subject_id: Uuid,
) -> Result<(), AppError> {
    let key = format!("refresh:{}", token);
    redis::cmd("SET")
        .arg(&key)
        .arg(subject_id.to_string())
        .arg("EX")
        .arg(7 * 24 * 60 * 60) // 7 days
        .query_async::<()>(redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

pub async fn get_refresh_token_subject(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
) -> Result<Option<Uuid>, AppError> {
    let key = format!("refresh:{}", token);
    let val: Option<String> = redis.get(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    match val {
        Some(s) => Ok(Some(Uuid::parse_str(&s).map_err(|e| AppError::Internal(e.to_string()))?)),
        None => Ok(None),
    }
}

pub async fn delete_refresh_token(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
) -> Result<(), AppError> {
    let key = format!("refresh:{}", token);
    redis.del::<_, ()>(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

// MFA step token (short lived, stored in redis)
pub fn generate_mfa_token() -> String {
    Uuid::new_v4().to_string()
}

pub async fn store_mfa_token(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
    subject_id: Uuid,
) -> Result<(), AppError> {
    let key = format!("mfa:{}", token);
    redis::cmd("SET")
        .arg(&key)
        .arg(subject_id.to_string())
        .arg("EX")
        .arg(5 * 60) // 5 minutes
        .query_async::<()>(redis)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

pub async fn get_mfa_token_subject(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
) -> Result<Option<Uuid>, AppError> {
    let key = format!("mfa:{}", token);
    let val: Option<String> = redis.get(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    match val {
        Some(s) => Ok(Some(Uuid::parse_str(&s).map_err(|e| AppError::Internal(e.to_string()))?)),
        None => Ok(None),
    }
}

pub async fn delete_mfa_token(
    redis: &mut redis::aio::MultiplexedConnection,
    token: &str,
) -> Result<(), AppError> {
    let key = format!("mfa:{}", token);
    redis.del::<_, ()>(&key).await.map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}
