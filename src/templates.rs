use askama::Template;

/// Sign-in form. `error` is empty when there is nothing to report;
/// `retry_secs` is nonzero while the account is locked out.
#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTpl<'a> {
    pub rd: &'a str,
    pub csrf: &'a str,
    pub error: &'a str,
    pub retry_secs: u64,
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
