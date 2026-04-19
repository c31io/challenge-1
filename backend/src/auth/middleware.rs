use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};

use crate::auth::tokens::{is_token_revoked, verify_access_token};
use crate::db::models::Role;
use crate::error::AppError;
use crate::AppState;

#[derive(Clone)]
pub struct AuthContext {
    pub subject_id: uuid::Uuid,
    pub role: Role,
    pub jti: String,
    pub exp: usize,
}

pub async fn require_auth(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let claims = verify_access_token(auth.token())?;
    let mut redis = state.redis.clone();
    if is_token_revoked(&mut redis, &claims.jti).await? {
        return Err(AppError::Unauthorized("Token revoked".into()));
    }
    let subject_id = claims.sub.parse().map_err(|_| AppError::Unauthorized("Invalid subject".into()))?;
    let ctx = AuthContext {
        subject_id,
        role: claims.role,
        jti: claims.jti,
        exp: claims.exp,
    };
    request.extensions_mut().insert(ctx);
    Ok(next.run(request).await)
}

pub fn require_role(expected: Role) -> impl Clone + Fn(State<AppState>, Request, Next) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response, AppError>> + Send>> {
    move |State(_state): State<AppState>, request: Request, next: Next| {
        let expected = expected.clone();
        Box::pin(async move {
            let ctx = request
                .extensions()
                .get::<AuthContext>()
                .cloned()
                .ok_or_else(|| AppError::Unauthorized("Unauthorized".into()))?;
            if ctx.role != expected {
                return Err(AppError::Forbidden("Insufficient privileges".into()));
            }
            Ok(next.run(request).await)
        })
    }
}
