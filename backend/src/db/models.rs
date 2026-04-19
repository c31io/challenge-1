use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::Type, Deserialize, Serialize, PartialEq)]
#[sqlx(type_name = "subject_role", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    CommunityStaff,
    PlatformStaff,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Member => "member",
            Role::CommunityStaff => "community_staff",
            Role::PlatformStaff => "platform_staff",
        }
    }
    pub fn display(&self) -> &'static str {
        match self {
            Role::Member => "Member",
            Role::CommunityStaff => "Community Staff",
            Role::PlatformStaff => "Platform Staff",
        }
    }
}

#[derive(Debug, FromRow)]
pub struct Subject {
    pub id: Uuid,
    pub role: Role,
    pub email: String,
    pub password_hash: Option<String>,
    pub totp_secret: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
pub struct PasskeyCredential {
    pub id: Uuid,
    pub subject_id: Uuid,
    pub credential_id: String,
    pub passkey_json: String,
    pub created_at: DateTime<Utc>,
}
