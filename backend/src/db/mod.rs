use sqlx::PgPool;
use uuid::Uuid;

use crate::db::models::{PasskeyCredential, Subject};
use crate::error::AppError;

pub mod models;

pub async fn create_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn find_subject_by_id(pool: &PgPool, id: Uuid) -> Result<Subject, AppError> {
    sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1"
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .map_err(|_| AppError::NotFound("Subject not found".into()))
}

pub async fn find_subject_by_email(pool: &PgPool, email: &str) -> Result<Subject, AppError> {
    sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE email = $1"
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .map_err(|_| AppError::Unauthorized("Invalid credentials".into()))
}

pub async fn count_passkeys(pool: &PgPool, subject_id: Uuid) -> Result<i64, AppError> {
    sqlx::query_scalar("SELECT COUNT(*) FROM passkey_credentials WHERE subject_id = $1")
        .bind(subject_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

pub async fn find_passkeys_by_subject(pool: &PgPool, subject_id: Uuid) -> Result<Vec<PasskeyCredential>, AppError> {
    sqlx::query_as(
        "SELECT id, subject_id, credential_id, passkey_json, created_at FROM passkey_credentials WHERE subject_id = $1"
    )
    .bind(subject_id)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

pub async fn find_passkey_by_credential_id(pool: &PgPool, credential_id: &str) -> Result<PasskeyCredential, AppError> {
    sqlx::query_as(
        "SELECT id, subject_id, credential_id, passkey_json, created_at FROM passkey_credentials WHERE credential_id = $1"
    )
    .bind(credential_id)
    .fetch_one(pool)
    .await
    .map_err(|_| AppError::Unauthorized("Credential not found".into()))
}
