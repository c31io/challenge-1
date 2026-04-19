ALTER TABLE passkey_credentials
ADD CONSTRAINT unique_credential_id UNIQUE (credential_id);
