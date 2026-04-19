use axum::{extract::Extension, Json};
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthContext;
use crate::error::AppError;

#[derive(Deserialize)]
pub struct EchoRequest {
    pub text: String,
}

#[derive(Serialize)]
pub struct EchoResponse {
    pub echoed: String,
}

pub async fn echo(
    Extension(ctx): Extension<AuthContext>,
    Json(payload): Json<EchoRequest>,
) -> Result<Json<EchoResponse>, AppError> {
    let prefix = match ctx.role {
        crate::db::models::Role::Member => "Member",
        crate::db::models::Role::CommunityStaff => "Community Staff",
        crate::db::models::Role::PlatformStaff => "Platform Staff",
    };
    Ok(Json(EchoResponse {
        echoed: format!("[{}] {}", prefix, payload.text),
    }))
}
