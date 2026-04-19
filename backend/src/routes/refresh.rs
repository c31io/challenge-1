use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};

use crate::auth::tokens::{
    delete_refresh_token, generate_refresh_token, get_refresh_token_subject, issue_access_token,
    store_refresh_token,
};
use crate::db::models::Subject;
use crate::error::AppError;
use crate::AppState;

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Serialize)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
}

pub async fn refresh_token(
    State(state): State<AppState>,
    Json(payload): Json<RefreshRequest>,
) -> Result<Json<RefreshResponse>, AppError> {
    let mut redis = state.redis.clone();
    let subject_id = get_refresh_token_subject(&mut redis, &payload.refresh_token)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid refresh token".into()))?;

    let subject: Subject = sqlx::query_as(
        "SELECT id, role, email, password_hash, totp_secret, created_at FROM subjects WHERE id = $1",
    )
    .bind(subject_id)
    .fetch_one(&state.db)
    .await
    .map_err(|_| AppError::Unauthorized("Invalid refresh token".into()))?;

    // Rotate refresh token: delete old, issue new
    delete_refresh_token(&mut redis, &payload.refresh_token).await?;

    let access = issue_access_token(subject.id, subject.role)?;
    let new_refresh = generate_refresh_token();
    store_refresh_token(&mut redis, &new_refresh, subject.id).await?;

    Ok(Json(RefreshResponse {
        access_token: access,
        refresh_token: new_refresh,
    }))
}
