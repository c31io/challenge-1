pub mod account;
pub mod echo;
pub mod login;
pub mod logout;
pub mod refresh;
pub mod signup;

use serde::Serialize;

#[derive(Serialize)]
pub struct MessageResponse {
    pub message: String,
}
