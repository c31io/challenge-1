use axum::{extract::State, Json};
use serde::Deserialize;

use crate::auth::tokens::{
    delete_refresh_token, get_refresh_token_subject, issue_token_pair,
};
use crate::db::find_subject_by_id;
use crate::error::AppError;
use crate::AppState;

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

pub async fn refresh_token(
    State(state): State<AppState>,
    Json(payload): Json<RefreshRequest>,
) -> Result<Json<crate::auth::tokens::TokenPairResponse>, AppError> {
    let mut redis = state.redis.clone();
    let subject_id = get_refresh_token_subject(&mut redis, &payload.refresh_token)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid refresh token".into()))?;

    let subject = find_subject_by_id(&state.db, subject_id)
        .await
        .map_err(|_| AppError::Unauthorized("Invalid refresh token".into()))?;

    delete_refresh_token(&mut redis, &payload.refresh_token).await?;

    let tokens = issue_token_pair(&mut redis, subject.id, subject.role).await?;
    Ok(Json(tokens))
}
