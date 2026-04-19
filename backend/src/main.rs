mod auth;
mod config;
mod db;
mod error;
mod routes;

use axum::{
    middleware,
    routing::{delete, get, post},
    Router,
};
use db::models::Role;
use tower_http::cors::{Any, CorsLayer};

use crate::auth::middleware::{require_auth, require_role};
use crate::auth::passkey::build_webauthn;
use crate::config::CONFIG;
use crate::db::create_pool;
use crate::routes::{
    account::*, echo::*, login::*, logout::*, refresh::*, signup::*,
};

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub redis: redis::aio::MultiplexedConnection,
    pub webauthn: auth::passkey::WebAuthn,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt::init();

    let db = create_pool(&CONFIG.database_url).await?;
    sqlx::migrate!("./migrations").run(&db).await?;

    let redis_client = redis::Client::open(CONFIG.redis_url.clone())?;
    let redis = redis_client.get_multiplexed_async_connection().await?;

    let webauthn = build_webauthn()?;

    let state = AppState { db, redis, webauthn };

    let frontend_origin: axum::http::HeaderValue = CONFIG.frontend_origin.parse()
        .expect("Invalid FRONTEND_ORIGIN");
    let cors = CorsLayer::new()
        .allow_origin(frontend_origin)
        .allow_methods(Any)
        .allow_headers(Any);

    // Auth-required account routes
    let account_routes = Router::new()
        .route("/2fa/enable-totp", post(enable_totp))
        .route("/2fa/verify-totp", post(verify_totp_endpoint))
        .route("/2fa/disable-totp", post(disable_totp))
        .route("/2fa/register-passkey/begin", post(register_passkey_begin))
        .route("/2fa/register-passkey/finish", post(register_passkey_finish))
        .route("/2fa/remove-passkey", post(remove_passkey))
        .route("/passkeys", get(list_passkeys))
        .route("/me", get(me))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    // Echo routes with role guards
    let echo_member = Router::new()
        .route("/", post(echo))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_role(Role::Member)))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let echo_community = Router::new()
        .route("/", post(echo))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_role(Role::CommunityStaff)))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let echo_platform = Router::new()
        .route("/", post(echo))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_role(Role::PlatformStaff)))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let public = Router::new()
        .route("/api/signup", post(signup))
        .route("/api/login/password", post(login_password))
        .route("/api/login/otp", post(login_otp))
        .route("/api/login/passkey/begin", post(login_passkey_begin))
        .route("/api/login/passkey/finish", post(login_passkey_finish))
        .route("/api/refresh", post(refresh_token));

    let protected = Router::new()
        .route("/api/logout", post(logout))
        .route("/api/account", delete(delete_account))
        .nest("/api/account", account_routes)
        .nest("/api/echo/member", echo_member)
        .nest("/api/echo/community_staff", echo_community)
        .nest("/api/echo/platform_staff", echo_platform)
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let app = public
        .merge(protected)
        .layer(cors)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    tracing::info!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;

    Ok(())
}
