use axum::{extract::Extension, extract::State, Json};
use chrono::Utc;
use serde::Serialize;

use crate::auth::middleware::AuthContext;
use crate::auth::tokens::revoke_access_token;
use crate::error::AppError;
use crate::AppState;

#[derive(Serialize)]
pub struct LogoutResponse {
    pub message: String,
}

pub async fn logout(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<LogoutResponse>, AppError> {
    let mut redis = state.redis.clone();
    let now = Utc::now().timestamp() as usize;
    let ttl = if ctx.exp > now {
        ctx.exp - now
    } else {
        0
    };
    if ttl > 0 {
        revoke_access_token(&mut redis, &ctx.jti, ttl).await?;
    }
    Ok(Json(LogoutResponse {
        message: "Logged out successfully".into(),
    }))
}
