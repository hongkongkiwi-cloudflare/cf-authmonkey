use askama::Template;

/// A link rendered as a "sign in with …" button on the login page.
pub struct SourceLink<'a> {
    pub id: &'a str,
    pub label: &'a str,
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
}

#[derive(Template)]
#[template(path = "signedout.html")]
pub struct SignedOutTpl;

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomeTpl<'a> {
    pub username: &'a str,
}
