use askama::Template;

/// A link rendered as a "sign in with …" button on the login page.
pub struct SourceLink<'a> {
    pub id: &'a str,
    pub label: &'a str,
}

/// One scope line on the consent screen.
pub struct ScopeView<'a> {
    pub name: &'a str,
    pub desc: &'a str,
}

/// A browser session row in the self-service portal.
pub struct SessView<'a> {
    pub sid: &'a str,
    pub seen: &'a str,
    pub current: bool,
}

/// An authorized application (client) in the self-service portal.
pub struct AppView<'a> {
    pub client_id: &'a str,
    pub name: &'a str,
    pub scopes: &'a str,
}

/// A linked external identity in the self-service portal.
pub struct LinkView<'a> {
    pub source: &'a str,
    pub email: &'a str,
}

/// Sign-in form. `error` is empty when there is nothing to report;
/// `retry_secs` is nonzero while the account is locked out.
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTpl<'a> {
    pub rd: &'a str,
    /// `rd`, percent-encoded for use in a link href.
    pub rd_enc: &'a str,
    pub csrf: &'a str,
    pub error: &'a str,
    pub retry_secs: u64,
    pub sources: &'a [SourceLink<'a>],
    pub magic_enabled: bool,
    pub passkey_enabled: bool,
    pub otp_enabled: bool,
    pub reset_enabled: bool,
    pub turnstile_site_key: &'a str,
}

#[derive(Template)]
#[template(path = "message.html")]
pub struct MessageTpl<'a> {
    pub title: &'a str,
    pub message: &'a str,
}

#[derive(Template)]
#[template(path = "logout.html")]
pub struct LogoutTpl<'a> {
    pub username: &'a str,
    pub csrf: &'a str,
    pub rd: &'a str,
}

#[derive(Template)]
#[template(path = "signedout.html")]
pub struct SignedOutTpl;

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomeTpl<'a> {
    pub username: &'a str,
}

/// One application entry on the `/apps` Application Launcher page.
pub struct LauncherApp {
    pub host: String,
    pub url: String,
    pub require_mfa: bool,
}

#[derive(Template)]
#[template(path = "apps.html")]
pub struct AppsTpl<'a> {
    pub username: &'a str,
    pub apps: &'a [LauncherApp],
}

#[derive(Template)]
#[template(path = "device.html")]
pub struct DeviceTpl<'a> {
    pub username: &'a str,
    pub csrf: &'a str,
    pub user_code: &'a str,
    pub error: &'a str,
    pub message: &'a str,
}

/// "Authorize <app> on your account?" — the MCP/consent screen.
#[derive(Template)]
#[template(path = "consent.html")]
pub struct ConsentTpl<'a> {
    pub client_name: &'a str,
    pub scopes: &'a [ScopeView<'a>],
    pub csrf: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub scope: &'a str,
    pub state: &'a str,
    pub challenge: &'a str,
    pub method: &'a str,
    pub nonce: &'a str,
    pub resource: &'a str,
}

/// Self-service portal.
#[derive(Template)]
#[template(path = "account.html")]
pub struct AccountTpl<'a> {
    pub username: &'a str,
    pub display: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub groups: &'a [String],
    pub sessions: &'a [SessView<'a>],
    pub apps: &'a [AppView<'a>],
    pub links: &'a [LinkView<'a>],
    pub csrf: &'a str,
    pub is_admin: bool,
    pub impersonator: &'a str,
    pub has_required_actions: bool,
}

/// Invitation acceptance form.
#[derive(Template)]
#[template(path = "invite.html")]
pub struct InviteTpl<'a> {
    pub csrf: &'a str,
    pub token: &'a str,
    pub email: &'a str,
    pub error: &'a str,
}

/// Pending required actions page.
#[derive(Template)]
#[template(path = "required.html")]
pub struct RequiredTpl<'a> {
    pub username: &'a str,
    pub display: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub csrf: &'a str,
    pub needs_password: bool,
    pub needs_profile: bool,
    pub needs_mfa: bool,
    pub needs_terms: bool,
    pub needs_verify_email: bool,
}

#[derive(Template)]
#[template(path = "magic.html")]
pub struct MagicTpl<'a> {
    pub csrf: &'a str,
    pub rd: &'a str,
    pub rd_enc: &'a str,
}

/// Second-factor challenge shown after a correct password.
#[derive(Template)]
#[template(path = "totp.html")]
pub struct TotpTpl<'a> {
    pub csrf: &'a str,
    pub error: &'a str,
}

/// TOTP enrollment/management page.
#[derive(Template)]
#[template(path = "totp_setup.html")]
pub struct TotpSetupTpl<'a> {
    pub enabled: bool,
    pub secret: &'a str,
    pub uri: &'a str,
    pub csrf: &'a str,
    /// Newly generated one-time recovery codes (shown once on enable).
    pub recovery_codes: &'a [String],
    pub recovery_remaining: i64,
}

/// Passkey management page (list + register + delete).
#[derive(Template)]
#[template(path = "passkeys.html")]
pub struct PasskeysTpl<'a> {
    pub username: &'a str,
    pub creds: &'a [(String, String)],
    pub csrf: &'a str,
}

/// Passkey sign-in page (JS runs the ceremony).
#[derive(Template)]
#[template(path = "passkey_login.html")]
pub struct PasskeyLoginTpl<'a> {
    pub rd: &'a str,
}

/// "Email me a code" request page.
#[derive(Template)]
#[template(path = "otp_request.html")]
pub struct OtpRequestTpl<'a> {
    pub csrf: &'a str,
    pub rd: &'a str,
    pub rd_enc: &'a str,
    pub error: &'a str,
}

/// 6-digit code entry page after an OTP email was sent.
#[derive(Template)]
#[template(path = "otp_verify.html")]
pub struct OtpVerifyTpl<'a> {
    pub token: &'a str,
    pub csrf: &'a str,
    pub rd: &'a str,
    pub error: &'a str,
}

/// "Email me a reset link" request page.
#[derive(Template)]
#[template(path = "reset_request.html")]
pub struct ResetRequestTpl<'a> {
    pub csrf: &'a str,
    pub error: &'a str,
}

/// New-password form reached from a reset e-mail link.
#[derive(Template)]
#[template(path = "reset_password.html")]
pub struct ResetPasswordTpl<'a> {
    pub csrf: &'a str,
    pub token: &'a str,
    pub error: &'a str,
}

/// Admin console rows: one user with their groups.
pub struct AdminUserView<'a> {
    pub username: &'a str,
    pub display: &'a str,
    pub email: &'a str,
    pub enabled: bool,
    pub totp_enabled: bool,
    pub mfa_enabled: bool,
    pub groups: &'a [String],
}

/// Admin user-detail session row.
pub struct AdminSessionView {
    pub sid: String,
    pub seen: String,
}

/// Admin user-detail authorized application row.
pub struct AdminUserAppView {
    pub client_id: String,
    pub name: String,
    pub scopes: String,
}

/// Admin user-detail page.
#[derive(Template)]
#[template(path = "admin_user.html")]
pub struct AdminUserTpl<'a> {
    pub admin: &'a str,
    pub username: &'a str,
    pub display: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub enabled: bool,
    pub totp_enabled: bool,
    pub recovery_remaining: i64,
    pub created: String,
    pub groups: &'a [String],
    pub needs_change_password: bool,
    pub needs_update_profile: bool,
    pub needs_enroll_mfa: bool,
    pub needs_verify_email: bool,
    pub needs_accept_terms: bool,
    pub sessions: &'a [AdminSessionView],
    pub apps: &'a [AdminUserAppView],
    pub passkeys: &'a [(String, String)],
    pub links: &'a [(String, String)],
    pub audit: &'a [AdminAuditView<'a>],
    pub csrf: &'a str,
}

/// Admin console rows: one audit event.
pub struct AdminAuditView<'a> {
    pub id: i64,
    pub ts: String,
    pub event: &'a str,
    pub username: &'a str,
    pub source: &'a str,
    pub detail: &'a str,
}

/// Admin console rows: one OAuth client.
pub struct AdminClientView<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub source: &'a str,
    pub redirect_uris: &'a str,
    pub scopes: &'a str,
    pub allow_introspect: bool,
    pub allow_client_credentials: bool,
}

/// Admin console row: one Service Token (Cloudflare Access style).
pub struct AdminServiceTokenView {
    pub id: i64,
    pub name: String,
    pub client_id: String,
    pub created_by: String,
    pub expires: String,
    pub last_seen: String,
}

/// Admin console row: one configured Access Policy.
pub struct AdminPolicyView {
    pub host: String,
    pub paths: String,
    pub action: String,
    pub summary: String,
    pub require_mfa: bool,
}

/// Admin console row: one Admin REST API token.
pub struct AdminApiTokenView {
    pub id: i64,
    pub name: String,
    pub scopes: String,
    pub created_by: String,
    pub expires: String,
    pub last_used: String,
}

/// Admin console row: one JWT signing key.
pub struct AdminJwtKeyView {
    pub kid: String,
    pub status: String,
    pub created: String,
}

/// /admin — operator pages (users+groups, audit, clients, service tokens, API tokens, JWT keys, policies).
#[derive(Template)]
#[template(path = "admin.html")]
pub struct AdminTpl<'a> {
    pub username: &'a str,
    pub users: &'a [AdminUserView<'a>],
    pub audit: &'a [AdminAuditView<'a>],
    pub clients: &'a [AdminClientView<'a>],
    pub service_tokens: &'a [AdminServiceTokenView],
    pub api_tokens: &'a [AdminApiTokenView],
    pub jwt_keys: &'a [AdminJwtKeyView],
    pub policies: &'a [AdminPolicyView],
    pub db_backend: &'a str,
    pub cache_backend: &'a str,
    pub turnstile_enabled: bool,
    pub geo_summary: &'a str,
    pub csrf: &'a str,
    pub q: &'a str,
    pub status_filter: &'a str,
    pub mfa_filter: &'a str,
    pub aq: &'a str,
    pub total_users: usize,
    pub enabled_users: usize,
    pub mfa_users: usize,
    pub shown_users: usize,
    pub active_sessions: i64,
    pub client_count: usize,
}
