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
    Ok(Json(EchoResponse {
        echoed: format!("[{}] {}", ctx.role.display(), payload.text),
    }))
}
