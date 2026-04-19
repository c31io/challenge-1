use webauthn_rs::prelude::*;
use crate::config::CONFIG;
use crate::error::AppError;

pub type WebAuthn = webauthn_rs::Webauthn;

pub fn build_webauthn() -> Result<WebAuthn, AppError> {
    let rp_origin = Url::parse(&CONFIG.webauthn_rp_origin)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let wan = WebauthnBuilder::new(&CONFIG.webauthn_rp_id, &rp_origin)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .rp_name(&CONFIG.webauthn_rp_name)
        .build()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(wan)
}
