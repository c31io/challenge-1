use axum::{extract::Extension, extract::State, Json};

use crate::auth::middleware::AuthContext;
use crate::auth::tokens::revoke_access_token;
use crate::error::AppError;
use crate::routes::MessageResponse;
use crate::AppState;

pub async fn logout(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<MessageResponse>, AppError> {
    let mut redis = state.redis.clone();
    let now = chrono::Utc::now().timestamp() as usize;
    let ttl = ctx.exp.saturating_sub(now);
    if ttl > 0 {
        revoke_access_token(&mut redis, &ctx.jti, ttl).await?;
    }
    Ok(Json(MessageResponse {
        message: "Logged out successfully".into(),
    }))
}
