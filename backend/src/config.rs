use once_cell::sync::Lazy;
use std::env;

pub struct Config {
    pub database_url: String,
    pub redis_url: String,
    pub jwt_secret: String,
    pub webauthn_rp_id: String,
    pub webauthn_rp_origin: String,
    pub webauthn_rp_name: String,
    pub frontend_origin: String,
}

pub static CONFIG: Lazy<Config> = Lazy::new(|| Config {
    database_url: env::var("DATABASE_URL").expect("DATABASE_URL not set"),
    redis_url: env::var("REDIS_URL").expect("REDIS_URL not set"),
    jwt_secret: env::var("JWT_SECRET").expect("JWT_SECRET not set"),
    webauthn_rp_id: env::var("WEBAUTHN_RP_ID").unwrap_or_else(|_| "localhost".into()),
    webauthn_rp_origin: env::var("WEBAUTHN_RP_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into()),
    webauthn_rp_name: env::var("WEBAUTHN_RP_NAME").unwrap_or_else(|_| "Challenge1".into()),
    frontend_origin: env::var("FRONTEND_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into()),
});
