use totp_rs::{Algorithm, Secret, TOTP};
use crate::error::AppError;
use base64::{Engine as _, engine::general_purpose};
use rand::Rng;

pub fn generate_totp_secret() -> String {
    let mut rng = rand::thread_rng();
    let mut secret = [0u8; 20];
    rng.fill(&mut secret);
    Secret::Raw(secret.to_vec()).to_encoded().to_string()
}

pub fn build_totp(secret_b32: &str, issuer: Option<String>, account_name: String) -> Result<TOTP, AppError> {
    let secret = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|_| AppError::Internal("Invalid TOTP secret".into()))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        issuer,
        account_name,
    )
    .map_err(|e| AppError::Internal(e.to_string()))
}

pub fn verify_totp(secret_b32: &str, code: &str) -> Result<bool, AppError> {
    let totp = build_totp(secret_b32, None, "".to_string())?;
    Ok(totp.check_current(code).unwrap_or(false))
}

pub fn qr_code_base64(totp: &TOTP) -> Result<String, AppError> {
    let uri = totp.get_url();
    let qr = qrcode::QrCode::new(uri)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let image = qr.render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(general_purpose::STANDARD.encode(image))
}
