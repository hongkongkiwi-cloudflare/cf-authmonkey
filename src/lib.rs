pub mod admin;
pub mod api;
pub mod backend;
pub mod cache;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod db;
pub mod issuer;
pub mod oauth;
pub mod passkey;
pub mod password;
pub mod security;
pub mod selfservice;
pub mod smtp;
pub mod store;
pub mod templates;
pub mod web;
pub mod webhooks;

/// Current UNIX time in seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs() as i64
}
