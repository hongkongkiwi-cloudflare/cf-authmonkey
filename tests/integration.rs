use std::sync::Arc;

use authmonkey::config::Config;
use authmonkey::crypto;
use authmonkey::store::{Store, StoreError};
use authmonkey::web;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

fn test_config(dir: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        database: dir.join("authmonkey.db"),
        public_url: "http://127.0.0.1:7272".into(),
        cookie_domain: Some("example.com".into()),
        session_ttl_secs: 3600,
        secure_cookies: Some(false),
        sources: Vec::new(),
        policies: Vec::new(),
        audit_retention_days: 90,
        ..Config::default()
    }
}

fn setup() -> (axum::Router, Arc<Store>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice Example", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    (web::router(app), store, dir)
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> axum::response::Response {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers.iter() {
        b = b.header(*k, *v);
    }
    router
        .clone()
        .oneshot(b.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}

async fn body_string(resp: axum::response::Response) -> String {
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

fn set_cookie<'a>(resp: &'a axum::response::Response, name: &str) -> Option<&'a str> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            s.starts_with(&format!("{name}=")).then_some(s)
        })
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_string()
}

fn hidden_csrf(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let i = body.find(marker).expect("csrf hidden field present") + marker.len();
    let rest = &body[i..];
    rest[..rest.find('"').expect("csrf value terminator")].to_string()
}

fn login_headers(csrf_cookie: &str) -> [(&str, &str); 3] {
    [
        ("cookie", csrf_cookie),
        ("content-type", "application/x-www-form-urlencoded"),
        ("origin", "http://127.0.0.1:7272"),
    ]
}

#[tokio::test]
async fn login_and_forward_auth_flow() {
    let (router, _store, _dir) = setup();

    // Unauthenticated browser request -> redirect to the portal with rd set.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-uri", "/private/x"),
            ("x-forwarded-method", "GET"),
            ("accept", "text/html"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "http://127.0.0.1:7272/login?rd=https%3A//app.example.com/private/x"
    );

    // Login page hands out a CSRF cookie plus matching hidden field.
    let resp = send(
        &router,
        "GET",
        "/login?rd=https%3A%2F%2Fapp.example.com%2Fprivate%2Fx",
        &[],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    assert!(csrf_cookie.starts_with("am_csrf="));
    assert!(set_cookie(&resp, "am_csrf").unwrap().contains("HttpOnly"));
    let csrf = hidden_csrf(&body_string(resp).await);
    assert_eq!(csrf_cookie, format!("am_csrf={csrf}"));
    assert!(body_contains_rd_marker(&csrf)); // hex token, no surprises

    // CSRF mismatch is rejected outright.
    let form = "username=alice&password=x&csrf=deadbeef&rd=/";
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Cross-origin form post is rejected.
    let form = format!("username=alice&password=x&csrf={csrf}&rd=/");
    let resp = send(
        &router,
        "POST",
        "/login",
        &[
            ("cookie", csrf_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", "https://evil.example"),
        ],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Wrong password -> generic failure, no redirect, no cookie.
    let form = format!(
        "username=alice&password=nope-nope-nope&csrf={csrf}&rd=https%3A%2F%2Fapp.example.com%2Fprivate%2Fx"
    );
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        body_string(resp)
            .await
            .contains("Invalid username or password")
    );

    // Correct password -> redirect to rd + session cookie.
    let form = format!(
        "username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=https%3A%2F%2Fapp.example.com%2Fprivate%2Fx"
    );
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://app.example.com/private/x"
    );
    let session_cookie = set_cookie(&resp, "am_session").unwrap().to_string();
    assert!(session_cookie.contains("HttpOnly") && session_cookie.contains("SameSite=Lax"));
    let token = session_cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("am_session=")
        .to_string();

    // Verify with the session -> identity headers for the proxy to copy.
    let cookie = format!("am_session={token}");
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("cookie", cookie.as_str()),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-uri", "/private/x"),
            ("x-forwarded-method", "GET"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("remote-user").unwrap(), "alice");
    assert_eq!(resp.headers().get("remote-name").unwrap(), "Alice Example");
    assert_eq!(
        resp.headers().get("remote-email").unwrap(),
        "alice@example.com"
    );
    assert_eq!(resp.headers().get("remote-groups").unwrap(), "admins");
}

fn body_contains_rd_marker(csrf: &str) -> bool {
    csrf.len() == 64 && csrf.bytes().all(|b| b.is_ascii_hexdigit())
}

#[tokio::test]
async fn verify_api_clients_get_401_not_redirect() {
    let (router, _store, _dir) = setup();
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-method", "POST"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
}

#[tokio::test]
async fn verify_requires_forwarded_host() {
    let (router, _store, _dir) = setup();
    let resp = send(&router, "GET", "/api/verify", &[], "").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn repeated_failures_lock_the_account() {
    let (router, _store, _dir) = setup();
    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let headers = login_headers(&csrf_cookie);
    for _ in 0..5 {
        let form = format!("username=alice&password=wrong-wrong-wrong&csrf={csrf}&rd=/");
        let resp = send(&router, "POST", "/login", &headers, &form).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let form = format!("username=alice&password=wrong-wrong-wrong&csrf={csrf}&rd=/");
    let resp = send(&router, "POST", "/login", &headers, &form).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(body_string(resp).await.contains("Too many failed attempts"));
}

#[tokio::test]
async fn disabled_users_fail_closed() {
    let (router, store, _dir) = setup();
    let hash = crypto::hash_password(b"bob-password-1").unwrap();
    store
        .create_user("bob", &hash, "Bob", "bob@example.com")
        .unwrap();
    store.set_enabled("bob", false).unwrap();

    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!("username=bob&password=bob-password-1&csrf={csrf}&rd=/");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // An existing session dies the moment the user is disabled.
    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, 1000, 3600)
        .unwrap();
    assert!(store.session_user(&token_hash, 1001).unwrap().is_some());
    store.set_enabled("alice", false).unwrap();
    assert!(store.session_user(&token_hash, 1002).unwrap().is_none());
}

#[tokio::test]
async fn expired_sessions_fail_closed() {
    let (_router, store, _dir) = setup();
    let token = crypto::random_token().unwrap();
    let hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store.create_session(alice.id, &hash, 1000, 3600).unwrap();
    assert!(store.session_user(&hash, 4000).unwrap().is_some());
    assert!(store.session_user(&hash, 5000).unwrap().is_none());
    store.purge_expired_sessions(5000).unwrap();
    assert!(store.session_user(&hash, 4000).unwrap().is_none());
}

#[tokio::test]
async fn throttle_resets_after_window() {
    let (_router, store, _dir) = setup();
    for now in 0..5 {
        store.throttle_fail("carol", now).unwrap();
    }
    assert!(store.throttle_check("carol", 5).unwrap().is_some());
    store
        .throttle_fail("carol", 5 + authmonkey::store::THROTTLE_WINDOW_SECS + 1)
        .unwrap();
    assert_eq!(store.throttle_check("carol", 100_000).unwrap(), None);
}

#[tokio::test]
async fn duplicate_usernames_rejected() {
    let (_router, store, _dir) = setup();
    let hash = crypto::hash_password(b"password-abc").unwrap();
    let err = store.create_user("alice", &hash, "", "").unwrap_err();
    assert!(matches!(err, StoreError::UsernameTaken));
    let err = store
        .create_user("alice2", &hash, "", "ALICE@example.com")
        .unwrap_err();
    assert!(matches!(err, StoreError::EmailTaken));
}

#[tokio::test]
async fn password_change_takes_effect() {
    let (_router, store, _dir) = setup();
    let new_hash = crypto::hash_password(b"brand-new-pw-1").unwrap();
    assert!(store.set_password("alice", &new_hash).unwrap());
    let u = store.find_user("alice").unwrap().unwrap();
    assert!(crypto::verify_password(b"brand-new-pw-1", &u.password_hash));
    assert!(!crypto::verify_password(
        b"correct horse battery",
        &u.password_hash
    ));
    assert!(!store.set_password("ghost", &new_hash).unwrap());
}

#[test]
fn backup_snapshot_contains_users() {
    let (_router, store, dir) = setup();
    let dest = dir.path().join("backup.db");
    store.backup_to(&dest).unwrap();
    let copy = Store::open(&dest).unwrap();
    assert!(copy.find_user("alice").unwrap().is_some());
    assert!(copy.latest_audit("login_success").is_ok());
}

#[test]
fn totp_rfc6238_vector() {
    // RFC 6238 Appendix B secret (ASCII "12345678901234567890").
    let secret = crypto::base32(b"12345678901234567890");
    assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(crypto::totp_at(&secret, 1), Some("287082".into()));
    assert!(crypto::totp_verify(&secret, "287082", 59));
    assert!(!crypto::totp_verify(&secret, "287082", 59 + 61)); // outside skew
    assert!(!crypto::totp_verify(&secret, "abcdef", 59));
}

#[tokio::test]
async fn totp_login_flow() {
    let (router, store, _dir) = setup();
    let secret = crypto::base32(b"12345678901234567890");
    store.set_totp_secret("alice", &secret).unwrap();
    store.set_totp_enabled("alice", true).unwrap();

    // Password step succeeds but hands over to the factor challenge.
    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form =
        format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=%2Faccount");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(set_cookie(&resp, "am_session").is_none());
    let totp_cookie = cookie_pair(set_cookie(&resp, "am_totp").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    assert!(csrf.len() == 64);

    // Wrong code: bounce, but keep the attempt alive.
    let headers = [
        ("cookie", totp_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/login/totp",
        &headers,
        &format!("code=000000&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Correct code for the current 30-second step.
    let code = crypto::totp_at(&secret, (authmonkey::now() as u64) / 30).unwrap();
    let resp = send(
        &router,
        "POST",
        "/login/totp",
        &headers,
        &format!("code={code}&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resp, "am_session").is_some());

    // Session verifies.
    let session = set_cookie(&resp, "am_session").unwrap().to_string();
    let token = session
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("am_session=")
        .to_string();
    let cookie = format!("am_session={token}");
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("cookie", cookie.as_str()),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-method", "GET"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn totp_enrollment_flow() {
    let (router, store, _dir) = setup();
    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, authmonkey::now(), 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));

    let resp = send(
        &router,
        "GET",
        "/account/totp",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    let secret = page
        .split("<code class=\"secret\">")
        .nth(1)
        .and_then(|s| s.split('<').next())
        .expect("secret shown")
        .to_string();
    assert_eq!(secret.len(), 32);
    assert!(page.contains("otpauth://totp/AuthMonkey:alice"));

    // Wrong code does not enable.
    let csrf = hidden_csrf(&page);
    let resp = send(
        &router,
        "POST",
        "/account/totp/enable",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("code=000000&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!store.find_user("alice").unwrap().unwrap().totp_enabled);

    // Correct code enables the factor; password login then challenges.
    let code = crypto::totp_at(&secret, (authmonkey::now() as u64) / 30).unwrap();
    let resp = send(
        &router,
        "POST",
        "/account/totp/enable",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("code={code}&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(
        body.contains("Save these recovery codes now"),
        "body={body}"
    );
    let recovery_codes: Vec<String> = body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next().map(str::to_string))
        .collect();
    assert_eq!(recovery_codes.len(), 8);
    assert!(store.find_user("alice").unwrap().unwrap().totp_enabled);

    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=%2F");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(set_cookie(&resp, "am_session").is_none());
}

#[test]
fn safe_rd_redirect_targets() {
    let dom = Some("example.com");
    assert_eq!(web::safe_rd("", dom), "/");
    assert_eq!(web::safe_rd("/keep?me=1", dom), "/keep?me=1");
    assert_eq!(web::safe_rd("//evil.com", dom), "/");
    assert_eq!(web::safe_rd("/\\evil", dom), "/");
    assert_eq!(
        web::safe_rd("https://app.example.com/p", dom),
        "https://app.example.com/p"
    );
    assert_eq!(
        web::safe_rd("http://APP.EXAMPLE.COM:8443/p", dom),
        "http://APP.EXAMPLE.COM:8443/p"
    );
    assert_eq!(web::safe_rd("https://app.example.com.evil.com/", dom), "/");
    assert_eq!(web::safe_rd("https://evil.com/app.example.com", dom), "/");
    assert_eq!(web::safe_rd("https://app.example.com@evil.com/", dom), "/");
    assert_eq!(web::safe_rd("https://[2001:db8::1]/", dom), "/");
    assert_eq!(
        web::safe_rd("https://app.example.com/x\r\nEvil: 1", dom),
        "/"
    );
    assert_eq!(web::safe_rd("https://evil\\@app.example.com/", dom), "/");
    assert_eq!(
        web::safe_rd("https://evil.com\\@app.example.com/", dom),
        "/"
    );
    assert_eq!(
        web::safe_rd("https://app.example.com\\@evil.com/", dom),
        "/"
    );
    assert_eq!(web::safe_rd("https://app.example.com/", None), "/");
    assert_eq!(web::safe_rd("javascript:alert(1)", dom), "/");
    assert_eq!(web::safe_rd("https://[2001:db8::1]/", dom), "/");
    assert_eq!(
        web::safe_rd("https://[2001:db8::1]/p", Some("[2001:db8::1]")),
        "https://[2001:db8::1]/p"
    );
}

#[test]
fn config_validation_allows_ip_domains_and_checks_policy_hosts() {
    let mut cfg = Config {
        cookie_domain: Some("192.168.30.1".into()),
        ..Config::default()
    };
    assert!(cfg.validate().is_ok());
    cfg.policies = vec![authmonkey::config::Policy {
        host: "App.Example.com".into(),
        groups: vec!["staff".into()],
        require_mfa: None,
        ..Default::default()
    }];
    assert!(cfg.validate().is_ok());
    assert!(cfg.policy_for("app.example.com:443").is_some());
    cfg.policies[0].groups = vec!["bad group".into()];
    assert!(cfg.validate().is_err());
    cfg.cookie_domain = Some("singlelabel".into());
    cfg.policies.clear();
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn policy_requires_group_for_host() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.policies = vec![authmonkey::config::Policy {
        host: "private.example.com".into(),
        groups: vec!["staff".into()],
        require_mfa: None,
        ..Default::default()
    }];
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "a@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    let router = web::router(app);

    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, authmonkey::now(), 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let base_headers = [
        ("cookie", cookie.as_str()),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-method", "GET"),
    ];

    // No policy for this host: any authenticated user passes.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "open.example.com"),
            ("cookie", cookie.as_str()),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-method", "GET"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Restricted host without the group: denied, port ignored.
    for host in ["private.example.com", "private.example.com:8443"] {
        let headers = [
            base_headers[0],
            ("x-forwarded-host", host),
            base_headers[1],
            base_headers[2],
        ];
        let resp = send(&router, "GET", "/api/verify", &headers, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={host}");
    }
}

/// Minimal canned OpenID Provider: discovery, token and userinfo endpoints.
async fn mock_idp() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task_base = base.clone();
    tokio::spawn(async move {
        let base = task_base;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let mut got: Vec<u8> = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            // Drain the request body (POST /token) so the client never sees a
            // connection reset before our response.
            let head_end = got
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(got.len());
            let head = String::from_utf8_lossy(&got[..head_end]).to_lowercase();
            let content_length: usize = head
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .map(|v| v.trim().parse().ok())
                })
                .flatten()
                .unwrap_or(0);
            let mut body_len = got.len() - head_end;
            while body_len < content_length {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body_len += n;
            }
            let first_line = String::from_utf8_lossy(&got[..head_end.min(got.len())]);
            let path = first_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let resp_body = if path.starts_with("/.well-known") {
                format!(
                    "{{\"authorization_endpoint\":\"{base}/auth\",\"token_endpoint\":\"{base}/token\",\"userinfo_endpoint\":\"{base}/userinfo\"}}"
                )
            } else if path.starts_with("/token") {
                "{\"access_token\":\"at-1\",\"token_type\":\"Bearer\"}".to_string()
            } else if path.starts_with("/userinfo") {
                "{\"sub\":\"sub-42\",\"email\":\"carol@example.com\",\"email_verified\":true,\"name\":\"Carol Idp\"}"
                    .to_string()
            } else {
                "{}".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    base
}

#[tokio::test]
async fn oauth_oidc_login_flow() {
    let base = mock_idp().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.sources = vec![authmonkey::config::OAuthSource {
        id: "testidp".into(),
        label: "Test IdP".into(),
        kind: "oidc".into(),
        discovery_url: Some(base.clone()),
        client_id: "cid".into(),
        client_secret_env: "GK_TEST_IDP_SECRET".into(),
        scopes: None,
        auto_provision: Some(true),
        default_groups: Some(vec!["idp-users".into()]),
        groups_claim: None,
        group_map: Default::default(),
    }];
    // Edition 2024 makes env mutation unsafe; tests are single-threaded here.
    unsafe {
        std::env::set_var("GK_TEST_IDP_SECRET", "shh");
    }
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    let router = web::router(app);

    // The login page advertises the source.
    let resp = send(&router, "GET", "/login", &[], "").await;
    assert!(body_string(resp).await.contains("/login/oauth/testidp"));

    // Begin: redirect to the provider authorize URL with state + PKCE.
    let resp = send(&router, "GET", "/login/oauth/testidp?rd=%2Fafter", &[], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.starts_with(&format!("{base}/auth?")), "loc={loc}");
    assert!(loc.contains("code_challenge_method=S256"));
    let state = loc
        .split("state=")
        .nth(1)
        .map(|s| s.split('&').next().unwrap_or(""))
        .unwrap_or("")
        .to_string();
    assert!(!state.is_empty());
    let oauth_cookie = cookie_pair(set_cookie(&resp, "am_oauth").unwrap());
    assert!(oauth_cookie.starts_with("am_oauth="));

    // Callback with the code: auto-provisions carol@example.com.
    let cb = format!("/login/oauth/testidp/callback?code=the-code&state={state}");
    let cookie_header = oauth_cookie.as_str();
    let resp = send(&router, "GET", &cb, &[("cookie", cookie_header)], "").await;
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "loc={:?}",
        resp.headers().get(header::LOCATION)
    );
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/after");
    let session = set_cookie(&resp, "am_session").unwrap().to_string();
    let token = session
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("am_session=")
        .to_string();

    // The new session verifies, in the source's default group.
    let cookie = format!("am_session={token}");
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("cookie", cookie.as_str()),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-method", "GET"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("remote-email").unwrap(),
        "carol@example.com"
    );
    assert_eq!(resp.headers().get("remote-groups").unwrap(), "idp-users");
    let users = store.list_users().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "carol");

    // The upstream identity is linked, so a second login maps to the same user.
    let resp = send(&router, "GET", "/login/oauth/testidp?rd=%2F", &[], "").await;
    let loc2 = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let state2 = loc2
        .split("state=")
        .nth(1)
        .map(|s| s.split('&').next().unwrap_or(""))
        .unwrap_or("")
        .to_string();
    let oc2 = cookie_pair(set_cookie(&resp, "am_oauth").unwrap());
    let cb2 = format!("/login/oauth/testidp/callback?code=c2&state={state2}");
    let resp = send(&router, "GET", &cb2, &[("cookie", oc2.as_str())], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.list_users().unwrap().len(), 1);
}

#[tokio::test]
async fn oauth_issuer_flow_for_mcp_clients() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clients = vec![authmonkey::config::OAuthClient {
        id: "mcp".into(),
        name: "Test MCP Server".into(),
        secret_env: Some("GK_TEST_MCP_SECRET".into()),
        redirect_uris: vec!["https://mcp.example.com/cb".into()],
        scopes: None,
        allow_client_credentials: Some(false),
        allow_introspect: Some(true),
        subject_type: None,
        backchannel_logout_uri: None,
    }];
    unsafe {
        std::env::set_var("GK_TEST_MCP_SECRET", "mcp-secret-1");
    }
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, authmonkey::now(), 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));

    // MCP clients refuse servers whose metadata lacks PKCE support.
    let resp = send(
        &router,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[],
        "",
    )
    .await;
    let meta = body_string(resp).await;
    assert!(meta.contains("code_challenge_methods_supported"));
    assert!(meta.contains("S256"));
    assert!(meta.contains("registration_endpoint"));

    // RFC 7591 dynamic client registration (what MCP clients do).
    let resp = send(
        &router,
        "POST",
        "/register",
        &[("content-type", "application/json")],
        r#"{"redirect_uris":["http://127.0.0.1:9911/cb"],"client_name":"DCR app","token_endpoint_auth_method":"none"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let dcr = body_string(resp).await;
    assert!(dcr.contains("gk-"), "dcr={dcr}");

    let verifier = "a".repeat(64);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let authorize_url = format!(
        "/authorize?client_id=mcp&redirect_uri=https%3A%2F%2Fmcp.example.com%2Fcb&response_type=code&scope=mcp&state=st1&code_challenge={challenge}&code_challenge_method=S256"
    );

    // No session -> login, then consent screen.
    let resp = send(&router, "GET", &authorize_url, &[], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        resp.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/login?rd=")
    );

    let resp = send(
        &router,
        "GET",
        &authorize_url,
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let consent = body_string(resp).await;
    assert!(consent.contains("Test MCP Server"));
    let csrf = hidden_csrf(&consent);

    // Allow -> redirect back with a code.
    let form = format!(
        "csrf={csrf}&client_id=mcp&redirect_uri=https%3A%2F%2Fmcp.example.com%2Fcb&scope=mcp&state=st1&code_challenge={challenge}&code_challenge_method=S256&decision=allow"
    );
    let resp = send(
        &router,
        "POST",
        "/authorize",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        loc.starts_with("https://mcp.example.com/cb?code="),
        "loc={loc}"
    );
    assert!(loc.contains("state=st1"));
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // Code exchange with PKCE.
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fmcp.example.com%2Fcb&client_id=mcp&client_secret=mcp-secret-1&code_verifier={verifier}"
    );
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tok: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    let access = tok["access_token"].as_str().unwrap().to_string();
    let refresh = tok["refresh_token"].as_str().unwrap().to_string();
    assert!(tok["expires_in"].as_i64().unwrap() > 0);

    // Access tokens are Ed25519-signed JWTs; JWKS publishes the public key.
    assert_eq!(access.split('.').count(), 3, "access token is a JWT");
    let resp = send(&router, "GET", "/.well-known/jwks.json", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let jwks: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    let key = &jwks["keys"][0];
    assert_eq!(key["kty"], "OKP");
    assert_eq!(key["crv"], "Ed25519");
    assert_eq!(key["alg"], "EdDSA");
    assert!(key["kid"].as_str().is_some());
    assert!(key["x"].as_str().is_some());
    let seed = store.kv_get("jwt_ed25519_seed").unwrap().unwrap();
    let claims = crypto::jwt_verify(&seed, &access).expect("signature verifies");
    assert_eq!(claims["sub"], "alice");
    assert_eq!(claims["client_id"], "mcp");
    assert_eq!(claims["iss"], "http://127.0.0.1:7272");
    let mut tampered = access.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(crypto::jwt_verify(&seed, &tampered).is_none());
    // Discovery advertises the JWKS.
    let resp = send(&router, "GET", "/.well-known/openid-configuration", &[], "").await;
    assert!(body_string(resp).await.contains("/.well-known/jwks.json"));

    // Introspection (Basic client auth), as an MCP server would do.
    let basic = base64::engine::general_purpose::STANDARD.encode("mcp:mcp-secret-1");
    let auth_header = format!("Basic {basic}");
    let resp = send(
        &router,
        "POST",
        "/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", auth_header.as_str()),
        ],
        &format!("token={access}"),
    )
    .await;
    let body = body_string(resp).await;
    assert!(body.contains("\"active\":true"), "body={body}");
    assert!(body.contains("\"sub\":\"alice\""), "body={body}");

    // Revocation kills the access token.
    let resp = send(
        &router,
        "POST",
        "/revoke",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", auth_header.as_str()),
        ],
        &format!("token={access}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        "POST",
        "/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", auth_header.as_str()),
        ],
        &format!("token={access}"),
    )
    .await;
    assert!(body_string(resp).await.contains("\"active\":false"));

    // Refresh rotation, and reuse detection revokes the family.
    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh}&client_id=mcp&client_secret=mcp-secret-1"
    );
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert!(body_string(resp).await.contains("reuse"));

    // The self-service page lists the granted app; revoking it clears it.
    let resp = send(
        &router,
        "GET",
        "/account",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("Test MCP Server"), "page={page}");
    let csrf = hidden_csrf(&page);
    let resp = send(
        &router,
        "POST",
        "/account/apps/revoke",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={csrf}&client_id=mcp"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        !body_string(
            send(
                &router,
                "GET",
                "/account",
                &[("cookie", cookie.as_str())],
                ""
            )
            .await
        )
        .await
        .contains("Test MCP Server")
    );
}

#[tokio::test]
async fn magic_link_login_flow() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.magic_links = Some(true);
    cfg.smtp = Some(authmonkey::config::SmtpConfig {
        host: "127.0.0.1".into(),
        port: 25,
        from: "authmonkey@example.com".into(),
        username: None,
        password_env: None,
        mode: Some("plain".into()),
        dev_echo: Some(true),
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    let resp = send(&router, "GET", "/login/magic?rd=%2Faccount", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!("email=alice%40example.com&csrf={csrf}&rd=%2Faccount");
    let resp = send(
        &router,
        "POST",
        "/login/magic",
        &[
            ("cookie", csrf_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Check your inbox"));

    // dev_echo wrote the URL into the audit log instead of sending mail.
    let (_, _, link) = store
        .latest_audit("magic_link_sent")
        .unwrap()
        .expect("audit row");
    let token = link.rsplit('/').next().unwrap().to_string();
    let resp = send(&router, "GET", &format!("/magic/{token}"), &[], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/account");
    let cookie = cookie_pair(set_cookie(&resp, "am_session").unwrap());

    let resp = send(
        &router,
        "GET",
        "/account",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Your account"));

    // Single use.
    let resp = send(&router, "GET", &format!("/magic/{token}"), &[], "").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_accepts_email_as_identifier() {
    let (router, _store, _dir) = setup();
    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!(
        "username=alice%40example.com&password=correct%20horse%20battery&csrf={csrf}&rd=%2F"
    );
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resp, "am_session").is_some());
}

#[tokio::test]
async fn email_otp_login_flow() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.email_otp = Some(true);
    cfg.smtp = Some(authmonkey::config::SmtpConfig {
        host: "localhost".into(),
        port: 2525,
        from: "auth@localhost".into(),
        username: None,
        password_env: None,
        mode: Some("plain".into()),
        dev_echo: Some(true),
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // Request page mints a CSRF cookie.
    let resp = send(&router, "GET", "/login/otp?rd=%2Faccount", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);

    // Ask for a code by username.
    let form = format!("email=alice&csrf={csrf}&rd=%2Faccount");
    let resp = send(
        &router,
        "POST",
        "/login/otp",
        &[
            ("cookie", csrf_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // dev_echo wrote "token code" into the audit log instead of sending mail.
    let (_, _, detail) = store.latest_audit("email_otp_sent").unwrap().unwrap();
    let (token, code) = detail.split_once(' ').expect("token and code in dev echo");
    let code = code.to_string();

    // Wrong code bounces but keeps the attempt alive.
    let headers = [
        ("cookie", csrf_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/login/otp/verify",
        &headers,
        &format!("code=000000&token={token}&csrf={csrf}&rd=%2Faccount"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie(&resp, "am_session").is_none());

    // Right code signs in and redirects.
    let resp = send(
        &router,
        "POST",
        "/login/otp/verify",
        &headers,
        &format!("code={code}&token={token}&csrf={csrf}&rd=%2Faccount"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resp, "am_session").is_some());
    assert!(store.latest_audit("login_otp").unwrap().is_some());
}

#[tokio::test]
async fn email_otp_rejects_bad_csrf_and_rate_limits() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.email_otp = Some(true);
    cfg.smtp = Some(authmonkey::config::SmtpConfig {
        host: "localhost".into(),
        port: 2525,
        from: "auth@localhost".into(),
        username: None,
        password_env: None,
        mode: Some("plain".into()),
        dev_echo: Some(true),
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());
    let resp = send(&router, "GET", "/login/otp", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", csrf_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];

    // Bad CSRF is rejected.
    let resp = send(
        &router,
        "POST",
        "/login/otp",
        &headers,
        "email=alice&csrf=nope",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Rate limit after OTP_PER_HOUR requests.
    for _ in 0..3 {
        let resp = send(
            &router,
            "POST",
            "/login/otp",
            &headers,
            &format!("email=alice&csrf={csrf}"),
        )
        .await;
        assert!(resp.status() != StatusCode::TOO_MANY_REQUESTS);
    }
    let resp = send(
        &router,
        "POST",
        "/login/otp",
        &headers,
        &format!("email=alice&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn passkey_login_smoke() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.public_url = "http://login.example.com:7272".into();
    cfg.cookie_domain = Some("example.com".into());
    cfg.passkeys = Some(true);
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // Login page links to the passkey flow; the flow page itself renders.
    let resp = send(&router, "GET", "/login", &[], "").await;
    assert!(body_string(resp).await.contains("/login/passkey"));
    let resp = send(&router, "GET", "/login/passkey?rd=%2Faccount", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("am-login"));

    // Unauthenticated start yields a challenge for discoverable credentials.
    let resp = send(&router, "POST", "/login/passkey/start", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("\"state\""));
    assert!(body.contains("publicKey"));

    // Account management requires a session.
    let resp = send(&router, "GET", "/account/passkeys", &[], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    // Disabled on instances without passkeys configured.
    let dir2 = tempfile::tempdir().unwrap();
    let cfg2 = test_config(dir2.path());
    let store2 = Arc::new(Store::open(&cfg2.database).unwrap());
    let router2 = web::router(web::build_app(cfg2, Arc::clone(&store2)).unwrap());
    let resp = send(&router2, "POST", "/login/passkey/start", &[], "").await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_console_gate_groups_and_clients() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clients = vec![authmonkey::config::OAuthClient {
        id: "mcp".into(),
        name: "MCP box".into(),
        secret_env: Some("AM_ADMIN_TEST_SECRET".into()),
        redirect_uris: vec!["https://mcp.example.com/cb".into()],
        scopes: None,
        allow_client_credentials: Some(false),
        allow_introspect: Some(true),
        subject_type: None,
        backchannel_logout_uri: None,
    }];
    unsafe { std::env::set_var("AM_ADMIN_TEST_SECRET", "mcp-secret-admin-test") };
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    store
        .create_user("bob", &hash, "Bob", "bob@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // Sessions via the store (login flow is covered elsewhere).
    let token = crypto::random_token().unwrap();
    let alice_id = store.find_user("alice").unwrap().unwrap().id;
    store
        .create_session(
            alice_id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let admin_cookie = format!("am_session={}", crypto::hex(&token));
    let bob_token = crypto::random_token().unwrap();
    let bob_id = store.find_user("bob").unwrap().unwrap().id;
    store
        .create_session(
            bob_id,
            &crypto::token_hash(&bob_token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let bob_cookie = format!("am_session={}", crypto::hex(&bob_token));

    // No session → login redirect; non-admin → 403.
    let resp = send(&router, "GET", "/admin", &[], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = send(
        &router,
        "GET",
        "/admin",
        &[("cookie", bob_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Admin sees users, the pinned client, and audit rows.
    let resp = send(
        &router,
        "GET",
        "/admin",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("Admin console"));
    assert!(page.contains("alice"));
    assert!(page.contains("mcp"));
    let csrf = hidden_csrf(&page);

    // Group add/remove round-trip.
    let headers = [
        ("cookie", admin_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/admin/groups",
        &headers,
        &format!("username=bob&group=beta&action=add&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        store
            .list_users()
            .unwrap()
            .iter()
            .find(|u| u.username == "bob")
            .unwrap()
            .groups
            .contains(&"beta".to_string())
    );
    let resp = send(
        &router,
        "POST",
        "/admin/groups",
        &headers,
        &format!("username=bob&group=beta&action=remove&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        !store
            .list_users()
            .unwrap()
            .iter()
            .find(|u| u.username == "bob")
            .unwrap()
            .groups
            .contains(&"beta".to_string())
    );

    // Client introspect toggle and revoke (tokens die with the client).
    let resp = send(
        &router,
        "POST",
        "/admin/clients",
        &headers,
        &format!("client_id=mcp&action=toggle_introspect&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(!store.find_client("mcp").unwrap().unwrap().allow_introspect);
    let resp = send(
        &router,
        "POST",
        "/admin/clients",
        &headers,
        &format!("client_id=mcp&action=revoke&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.find_client("mcp").unwrap().is_none());

    // Bad CSRF is refused.
    let resp = send(
        &router,
        "POST",
        "/admin/groups",
        &headers,
        "username=bob&group=beta&action=add&csrf=nope",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

fn pkce_pair() -> (String, String) {
    let verifier = "a".repeat(64);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[tokio::test]
async fn oidc_id_token_and_userinfo() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clients = vec![authmonkey::config::OAuthClient {
        id: "web".into(),
        name: "Web App".into(),
        secret_env: None,
        redirect_uris: vec!["https://app.example.com/cb".into()],
        scopes: Some(vec![
            "openid".into(),
            "email".into(),
            "profile".into(),
            "mcp".into(),
        ]),
        allow_client_credentials: Some(false),
        allow_introspect: Some(false),
        subject_type: None,
        backchannel_logout_uri: None,
    }];
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice Example", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, authmonkey::now(), 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));

    let (verifier, challenge) = pkce_pair();
    let redirect = "https://app.example.com%2Fcb";
    let authz = format!(
        "/authorize?client_id=web&redirect_uri={redirect}&response_type=code&scope=openid%20email%20profile&state=st9&nonce=nonce-9&code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = send(&router, "GET", &authz, &[("cookie", cookie.as_str())], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let consent = body_string(resp).await;
    assert!(
        consent.contains("name=\"nonce\" value=\"nonce-9\""),
        "{consent}"
    );
    let csrf = hidden_csrf(&consent);

    let form = format!(
        "csrf={csrf}&client_id=web&redirect_uri={redirect}&scope=openid%20email%20profile&state=st9&code_challenge={challenge}&code_challenge_method=S256&nonce=nonce-9&decision=allow"
    );
    let resp = send(
        &router,
        "POST",
        "/authorize",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect}&client_id=web&code_verifier={verifier}"
    );
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    let tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let access = tok["access_token"].as_str().unwrap().to_string();
    let id_token = tok["id_token"].as_str().expect("id_token issued");
    let seed = store.kv_get("jwt_ed25519_seed").unwrap().unwrap();
    let claims = crypto::jwt_verify(&seed, id_token).expect("id_token signature");
    assert_eq!(claims["sub"], "alice");
    assert_eq!(claims["aud"], "web");
    assert_eq!(claims["nonce"], "nonce-9");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["name"], "Alice Example");

    // Discovery advertises the OIDC endpoints and EdDSA signing.
    let meta =
        body_string(send(&router, "GET", "/.well-known/openid-configuration", &[], "").await).await;
    assert!(meta.contains("userinfo_endpoint"), "meta={meta}");
    assert!(meta.contains("id_token_signing_alg_values_supported"));

    // /userinfo accepts the bearer access token.
    let bearer = format!("Bearer {access}");
    let resp = send(
        &router,
        "GET",
        "/userinfo",
        &[("authorization", bearer.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let info: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(info["sub"], "alice");
    assert_eq!(info["email"], "alice@example.com");
    assert_eq!(info["name"], "Alice Example");

    let resp = send(&router, "GET", "/userinfo", &[], "").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authorize_rejects_scope_beyond_client() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clients = vec![authmonkey::config::OAuthClient {
        id: "web".into(),
        name: "Web App".into(),
        secret_env: None,
        redirect_uris: vec!["https://app.example.com/cb".into()],
        scopes: Some(vec!["mcp".into()]),
        allow_client_credentials: Some(false),
        allow_introspect: Some(false),
        subject_type: None,
        backchannel_logout_uri: None,
    }];
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());
    let token = crypto::random_token().unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let (_verifier, challenge) = pkce_pair();
    let url = format!(
        "/authorize?client_id=web&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid%20mcp&code_challenge={challenge}&code_challenge_method=S256"
    );
    let resp = send(&router, "GET", &url, &[("cookie", cookie.as_str())], "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc.starts_with("https://app.example.com/cb?error=invalid_scope"),
        "loc={loc}"
    );
    let url = url.replace("openid%20mcp", "mcp");
    let resp = send(&router, "GET", &url, &[("cookie", cookie.as_str())], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn dynamic_registration_rejects_fake_loopback() {
    let (router, _store, _dir) = setup();
    for uri in [
        "http://localhost.evil.com/cb",
        "http://127.0.0.1.evil.com/cb",
    ] {
        let body = format!(r#"{{"redirect_uris":["{uri}"],"client_name":"Evil"}}"#);
        let resp = send(
            &router,
            "POST",
            "/register",
            &[("content-type", "application/json")],
            &body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri={uri}");
    }
    let resp = send(
        &router,
        "POST",
        "/register",
        &[("content-type", "application/json")],
        r#"{"redirect_uris":["http://localhost:9911/cb"],"client_name":"Local App"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let resp = send(
        &router,
        "POST",
        "/register",
        &[("content-type", "application/json")],
        r#"{"redirect_uris":["https://app.example.com/cb"],"scope":"not-a-scope"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn hash_overload_answers_503_without_counting_failures() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    let permits = app.hash_permits.clone();
    let mut held = Vec::new();
    while let Ok(p) = permits.clone().try_acquire_owned() {
        held.push(p);
    }
    let router = web::router(app);

    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=/");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        store
            .throttle_check("alice", authmonkey::now())
            .unwrap()
            .is_none()
    );
    assert!(store.latest_audit("login_failed").unwrap().is_none());
    drop(held);
}

#[tokio::test]
async fn unlink_refuses_to_leave_no_sign_in_method() {
    let (router, store, _dir) = setup();
    let user_id = store
        .create_oauth_user("oauthuser", "OAuth User", "oauth@example.com")
        .unwrap();
    store
        .link_identity("idp", "sub-1", user_id, "oauth@example.com")
        .unwrap();
    let token = crypto::random_token().unwrap();
    store
        .create_session(
            user_id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let resp = send(
        &router,
        "GET",
        "/account",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/account/identities/unlink",
        &headers,
        &format!("source=idp&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.list_links(user_id).unwrap().len(), 1);

    // With a second identity, removing one is allowed.
    store
        .link_identity("other", "sub-2", user_id, "other@example.com")
        .unwrap();
    let resp = send(
        &router,
        "POST",
        "/account/identities/unlink",
        &headers,
        &format!("source=idp&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let links = store.list_links(user_id).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].0, "other");
}

#[test]
fn unverified_upstream_email_is_not_linked_or_provisioned() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let store = Store::open(&cfg.database).unwrap();
    let src = authmonkey::config::OAuthSource {
        id: "idp".into(),
        label: "IdP".into(),
        kind: "oidc".into(),
        discovery_url: Some("https://idp.example.com".into()),
        client_id: "cid".into(),
        client_secret_env: "UNUSED_ENV".into(),
        scopes: None,
        auto_provision: Some(true),
        default_groups: Some(vec!["users".into()]),
        groups_claim: None,
        group_map: Default::default(),
    };
    let unverified = authmonkey::oauth::UpstreamIdentity {
        subject: "s1".into(),
        email: Some("victim@example.com".into()),
        email_verified: false,
        name: "Victim".into(),
        groups: vec![],
    };
    assert!(matches!(
        authmonkey::oauth::map_identity(&store, &src, &unverified).unwrap(),
        authmonkey::oauth::Mapped::Denied(_)
    ));
    assert!(store.list_users().unwrap().is_empty());

    let verified = authmonkey::oauth::UpstreamIdentity {
        email_verified: true,
        ..unverified
    };
    assert!(matches!(
        authmonkey::oauth::map_identity(&store, &src, &verified).unwrap(),
        authmonkey::oauth::Mapped::User { .. }
    ));
    let users = store.list_users().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].email, "victim@example.com");
    assert_eq!(users[0].groups, vec!["users".to_string()]);
}

#[tokio::test]
async fn passkey_scripts_are_same_origin_and_csp_allows_them() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.public_url = "http://login.example.com:7272".into();
    cfg.cookie_domain = Some("example.com".into());
    cfg.passkeys = Some(true);
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    let resp = send(&router, "GET", "/login", &[], "").await;
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("script-src 'self'"), "csp={csp}");
    assert!(csp.contains("connect-src 'self'"), "csp={csp}");

    let resp = send(&router, "GET", "/passkey-login.js", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert!(body_string(resp).await.contains("am-login"));
    let resp = send(&router, "GET", "/passkeys.js", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("am-register"));

    let resp = send(&router, "GET", "/login/passkey?rd=%2F", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("src=\"/passkey-login.js\""));
    assert!(!page.contains("<script>"));
}

#[tokio::test]
async fn revoke_is_scoped_to_the_owning_client() {
    let (_router, store, _dir) = setup();
    for id in ["client-a", "client-b"] {
        store
            .upsert_client(&authmonkey::store::Client {
                id: id.into(),
                name: id.into(),
                secret_hash: String::new(),
                redirect_uris: Vec::new(),
                scopes: vec!["mcp".into()],
                allow_client_credentials: false,
                allow_introspect: false,
                source: "config".into(),
            })
            .unwrap();
    }
    let now = authmonkey::now();
    store
        .put_access_token("token-hash", None, "client-a", "mcp", "", now, 3600)
        .unwrap();
    store
        .revoke_token_for_client("token-hash", "client-b")
        .unwrap();
    assert!(
        store
            .find_access_token("token-hash", now)
            .unwrap()
            .is_some()
    );
    store
        .revoke_token_for_client("token-hash", "client-a")
        .unwrap();
    assert!(
        store
            .find_access_token("token-hash", now)
            .unwrap()
            .is_none()
    );
}

fn add_public_client(store: &Store, id: &str, scopes: Vec<&str>) {
    store
        .upsert_client(&authmonkey::store::Client {
            id: id.into(),
            name: id.into(),
            secret_hash: String::new(),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            scopes: scopes.into_iter().map(str::to_owned).collect(),
            allow_client_credentials: false,
            allow_introspect: false,
            source: "config".into(),
        })
        .unwrap();
}

#[tokio::test]
async fn disabled_account_cannot_exchange_code_or_refresh_token() {
    let (router, store, _dir) = setup();
    add_public_client(&store, "web", vec!["mcp"]);
    let alice = store.find_user("alice").unwrap().unwrap();
    let now = authmonkey::now();
    let (verifier, challenge) = pkce_pair();
    let code = "code-disabled";
    store
        .create_code(
            &crypto::hex(&crypto::token_hash(code.as_bytes())),
            alice.id,
            "web",
            "https://app.example.com/cb",
            "mcp",
            &challenge,
            "",
            "",
            now,
        )
        .unwrap();
    let refresh = "refresh-disabled";
    store
        .put_refresh_token(
            &crypto::hex(&crypto::token_hash(refresh.as_bytes())),
            alice.id,
            "web",
            "mcp",
            "",
            now,
            3600,
        )
        .unwrap();
    store
        .put_access_token(
            "access-disabled",
            Some(alice.id),
            "web",
            "mcp",
            "",
            now,
            3600,
        )
        .unwrap();
    store.set_enabled("alice", false).unwrap();
    assert!(
        store
            .find_access_token("access-disabled", now)
            .unwrap()
            .is_none()
    );
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&client_id=web&code_verifier={verifier}"
    );
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(resp).await.contains("disabled"));
    let form = format!("grant_type=refresh_token&refresh_token={refresh}&client_id=web");
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn totp_replay_and_recovery_codes() {
    let (router, store, _dir) = setup();
    let secret = crypto::base32(b"12345678901234567890");
    store.set_totp_secret("alice", &secret).unwrap();
    store.set_totp_enabled("alice", true).unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    let step = (authmonkey::now() as u64 / 30) as i64;
    assert!(store.consume_totp_step("alice", step).unwrap());
    assert!(!store.consume_totp_step("alice", step).unwrap());

    let recovery = crypto::recovery_code().unwrap();
    let hash = crypto::recovery_code_hash(&recovery).unwrap();
    store.replace_recovery_codes(alice.id, &[hash]).unwrap();

    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form =
        format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=%2Faccount");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let totp_cookie = cookie_pair(set_cookie(&resp, "am_totp").unwrap());
    let totp_csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", totp_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/login/totp",
        &headers,
        &format!("code={recovery}&csrf={totp_csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(set_cookie(&resp, "am_session").is_some());

    // The recovery code is single-use.
    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let form = format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=%2F");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    let totp_cookie = cookie_pair(set_cookie(&resp, "am_totp").unwrap());
    let totp_csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", totp_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/login/totp",
        &headers,
        &format!("code={recovery}&csrf={totp_csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_reset_flow_revokes_sessions_and_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.password_reset = Some(true);
    cfg.smtp = Some(authmonkey::config::SmtpConfig {
        host: "localhost".into(),
        port: 25,
        from: "auth@example.com".into(),
        username: None,
        password_env: None,
        mode: Some("plain".into()),
        dev_echo: Some(true),
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    add_public_client(&store, "web", vec!["mcp"]);
    let alice = store.find_user("alice").unwrap().unwrap();
    let now = authmonkey::now();
    let session_token = crypto::random_token().unwrap();
    store
        .create_session(alice.id, &crypto::token_hash(&session_token), now, 3600)
        .unwrap();
    store
        .put_access_token(
            "reset-access-token",
            Some(alice.id),
            "web",
            "mcp",
            "",
            now,
            3600,
        )
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    let resp = send(&router, "GET", "/login/reset", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let resp = send(
        &router,
        "POST",
        "/login/reset",
        &[
            ("cookie", csrf_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("email=alice%40example.com&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (_, _, link) = store
        .latest_audit("password_reset_sent")
        .unwrap()
        .expect("reset audit row");
    let token = link.rsplit('/').next().unwrap().to_string();

    let resp = send(&router, "GET", &format!("/reset/{token}"), &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let resp = send(
        &router,
        "POST",
        &format!("/reset/{token}"),
        &[
            ("cookie", csrf_cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("password=brand-new-password&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let user = store.find_user("alice").unwrap().unwrap();
    assert!(crypto::verify_password(
        b"brand-new-password",
        &user.password_hash
    ));
    assert!(
        store
            .session_user(&crypto::token_hash(&session_token), now)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_access_token("reset-access-token", now)
            .unwrap()
            .is_none()
    );
    // Single use.
    let resp = send(&router, "GET", &format!("/reset/{token}"), &[], "").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn throttle_shared_between_username_and_email_login() {
    let (router, _store, _dir) = setup();
    let resp = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    for _ in 0..5 {
        let form =
            format!("username=alice%40example.com&password=wrong-wrong-wrong&csrf={csrf}&rd=/");
        let resp = send(
            &router,
            "POST",
            "/login",
            &login_headers(&csrf_cookie),
            &form,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let form = format!("username=alice&password=correct%20horse%20battery&csrf={csrf}&rd=/");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[test]
fn session_idle_timeout() {
    let (_router, store, _dir) = setup();
    let token = crypto::random_token().unwrap();
    let hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store.create_session(alice.id, &hash, 1000, 7200).unwrap();
    assert!(
        store
            .session_user_idle(&hash, 2000, 1800)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .session_user_idle(&hash, 3000, 1800)
            .unwrap()
            .is_none()
    );
    assert!(store.session_user_idle(&hash, 3000, 0).unwrap().is_some());
}

#[tokio::test]
async fn verify_enforces_mfa_policy() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.require_mfa = Some(true);
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());
    let token = crypto::random_token().unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let headers = [
        ("cookie", cookie.as_str()),
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-method", "GET"),
    ];
    let resp = send(&router, "GET", "/api/verify", &headers, "").await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(body_string(resp).await.contains("mfa_required"));

    store
        .set_totp_secret("alice", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        .unwrap();
    store.set_totp_enabled("alice", true).unwrap();
    let resp = send(&router, "GET", "/api/verify", &headers, "").await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn admin_user_management_flow() {
    let (router, store, _dir) = setup();
    let token = crypto::random_token().unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let resp = send(&router, "GET", "/admin", &[("cookie", cookie.as_str())], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("/admin/users/create"));
    let csrf = hidden_csrf(&page);
    let headers = [
        ("cookie", cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];

    let resp = send(
        &router,
        "POST",
        "/admin/users/create",
        &headers,
        &format!("csrf={csrf}&username=bob&password=bob-password-1&display=Bob&email=bob%40example.com&groups=staff,beta"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let bob = store.find_user("bob").unwrap().unwrap();
    let bob_row = store
        .list_users()
        .unwrap()
        .into_iter()
        .find(|u| u.username == "bob")
        .unwrap();
    assert_eq!(
        bob_row.groups,
        vec!["beta".to_string(), "staff".to_string()]
    );

    let resp = send(
        &router,
        "POST",
        "/admin/users/profile",
        &headers,
        &format!("csrf={csrf}&username=bob&display=Bobby&email=bobby%40example.com"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let bob_updated = store.find_user("bob").unwrap().unwrap();
    assert_eq!(bob_updated.display_name, "Bobby");
    assert_eq!(bob_updated.email, "bobby@example.com");

    let bob_session = crypto::random_token().unwrap();
    store
        .create_session(
            bob.id,
            &crypto::token_hash(&bob_session),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let resp = send(
        &router,
        "POST",
        "/admin/users/toggle",
        &headers,
        &format!("csrf={csrf}&username=bob&enabled=0"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(!store.find_user("bob").unwrap().unwrap().enabled);
    assert!(
        store
            .session_user(&crypto::token_hash(&bob_session), authmonkey::now())
            .unwrap()
            .is_none()
    );

    let resp = send(
        &router,
        "POST",
        "/admin/users/toggle",
        &headers,
        &format!("csrf={csrf}&username=bob&enabled=1"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.find_user("bob").unwrap().unwrap().enabled);

    let resp = send(
        &router,
        "POST",
        "/admin/users/password",
        &headers,
        &format!("csrf={csrf}&username=bob&password=new-bob-password"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let bob_after = store.find_user("bob").unwrap().unwrap();
    assert!(crypto::verify_password(
        b"new-bob-password",
        &bob_after.password_hash
    ));

    store
        .set_totp_secret("bob", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        .unwrap();
    store.set_totp_enabled("bob", true).unwrap();
    store
        .add_webauthn_credential("cred-1", bob.id, "{}", "passkey")
        .unwrap();
    let resp = send(
        &router,
        "POST",
        "/admin/users/mfa-reset",
        &headers,
        &format!("csrf={csrf}&username=bob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(!store.find_user("bob").unwrap().unwrap().totp_enabled);
    assert!(store.list_webauthn_credentials(bob.id).unwrap().is_empty());

    let now = authmonkey::now();
    store.throttle_fail_limit("bob", now, 5, 15, 900).unwrap();
    let resp = send(
        &router,
        "POST",
        "/admin/users/unlock",
        &headers,
        &format!("csrf={csrf}&username=bob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.throttle_check("bob", now).unwrap().is_none());

    let bob_session2 = crypto::random_token().unwrap();
    store
        .create_session(
            bob.id,
            &crypto::token_hash(&bob_session2),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let resp = send(
        &router,
        "POST",
        "/admin/users/revoke",
        &headers,
        &format!("csrf={csrf}&username=bob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        store
            .session_user(&crypto::token_hash(&bob_session2), authmonkey::now())
            .unwrap()
            .is_none()
    );

    // Self-delete is refused.
    let resp = send(
        &router,
        "POST",
        "/admin/users/delete",
        &headers,
        &format!("csrf={csrf}&username=alice"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(store.find_user("alice").unwrap().is_some());

    let resp = send(
        &router,
        "POST",
        "/admin/users/delete",
        &headers,
        &format!("csrf={csrf}&username=bob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.find_user("bob").unwrap().is_none());
}

#[tokio::test]
async fn password_change_revokes_oauth_tokens() {
    let (router, store, _dir) = setup();
    add_public_client(&store, "web", vec!["mcp"]);
    let alice = store.find_user("alice").unwrap().unwrap();
    let now = authmonkey::now();
    store
        .put_access_token(
            "pw-change-token",
            Some(alice.id),
            "web",
            "mcp",
            "",
            now,
            3600,
        )
        .unwrap();
    let token = crypto::random_token().unwrap();
    store
        .create_session(alice.id, &crypto::token_hash(&token), now, 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let resp = send(
        &router,
        "GET",
        "/account",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf = hidden_csrf(&body_string(resp).await);
    let resp = send(
        &router,
        "POST",
        "/account/password",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("current=correct%20horse%20battery&new=brand-new-pw-1&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        store
            .find_access_token("pw-change-token", now)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn refresh_scope_validation_does_not_burn_token() {
    let (router, store, _dir) = setup();
    add_public_client(&store, "web", vec!["mcp"]);
    let alice = store.find_user("alice").unwrap().unwrap();
    let now = authmonkey::now();
    let refresh = "refresh-scope-test";
    store
        .put_refresh_token(
            &crypto::hex(&crypto::token_hash(refresh.as_bytes())),
            alice.id,
            "web",
            "mcp",
            "",
            now,
            3600,
        )
        .unwrap();
    let form =
        format!("grant_type=refresh_token&refresh_token={refresh}&client_id=web&scope=openid");
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(resp).await.contains("invalid_scope"));
    // The rejected scope request must not have marked the token used.
    let form = format!("grant_type=refresh_token&refresh_token={refresh}&client_id=web");
    let resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn logout_redirects_only_to_safe_targets() {
    let (router, store, _dir) = setup();
    let token = crypto::random_token().unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&token));
    let resp = send(
        &router,
        "GET",
        "/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fgood",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("value=\"https://app.example.com/good\""));
    let csrf = hidden_csrf(&page);
    let resp = send(
        &router,
        "POST",
        "/logout",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={csrf}&rd=https%3A%2F%2Fapp.example.com%2Fgood"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "https://app.example.com/good"
    );
    assert!(
        store
            .session_user(&crypto::token_hash(&token), authmonkey::now())
            .unwrap()
            .is_none()
    );

    // Unsafe rd is rejected: falls back to the signed-out page.
    let token2 = crypto::random_token().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&token2),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie2 = format!("am_session={}", crypto::hex(&token2));
    let resp = send(
        &router,
        "GET",
        "/logout",
        &[("cookie", cookie2.as_str())],
        "",
    )
    .await;
    let csrf = hidden_csrf(&body_string(resp).await);
    let resp = send(
        &router,
        "POST",
        "/logout",
        &[
            ("cookie", cookie2.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={csrf}&rd=https%3A%2F%2Fevil.example%2F"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Signed out"));
}

#[tokio::test]
async fn otp_request_response_is_uniform_for_unknown_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.email_otp = Some(true);
    cfg.smtp = Some(authmonkey::config::SmtpConfig {
        host: "localhost".into(),
        port: 25,
        from: "auth@example.com".into(),
        username: None,
        password_env: None,
        mode: Some("plain".into()),
        dev_echo: Some(true),
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());
    let resp = send(&router, "GET", "/login/otp", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", csrf_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/login/otp",
        &headers,
        &format!("email=nobody%40example.com&csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("name=\"token\""), "body={body}");
    assert!(store.latest_audit("email_otp_sent").unwrap().is_none());
}

#[tokio::test]
async fn cli_user_lifecycle_commands() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cli.db");
    let cfg_path = dir.path().join("authmonkey.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "database = \"{}\"\npublic_url = \"http://127.0.0.1:7272\"\nsession_ttl_secs = 3600\n",
            db.display()
        ),
    )
    .unwrap();
    let cfg_str = cfg_path.to_str().unwrap().to_string();
    let pw_file = dir.path().join("pw");
    std::fs::write(&pw_file, "bob-password-1\n").unwrap();
    let pw_str = pw_file.to_str().unwrap().to_string();

    let run = |args: &[&str]| -> i32 {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        authmonkey::cli::run(&v).unwrap()
    };
    assert_eq!(
        run(&[
            "user",
            "add",
            "bob",
            "--group",
            "staff",
            "--password-file",
            &pw_str,
            "--config",
            &cfg_str
        ]),
        0
    );
    assert_eq!(run(&["--version"]), 0);
    let store = Store::open(&db).unwrap();
    let bob = store.find_user("bob").unwrap().unwrap();
    assert!(crypto::verify_password(
        b"bob-password-1",
        &bob.password_hash
    ));
    assert_eq!(
        store
            .list_users()
            .unwrap()
            .into_iter()
            .find(|u| u.username == "bob")
            .unwrap()
            .groups,
        vec!["staff".to_string()]
    );

    store
        .set_totp_secret("bob", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        .unwrap();
    store.set_totp_enabled("bob", true).unwrap();
    store
        .add_webauthn_credential("cred-cli", bob.id, "{}", "key")
        .unwrap();
    store
        .create_session(bob.id, &[1u8; 32], authmonkey::now(), 3600)
        .unwrap();
    store
        .throttle_fail_limit("bob", authmonkey::now(), 5, 15, 900)
        .unwrap();
    assert_eq!(run(&["user", "unlock", "bob", "--config", &cfg_str]), 0);
    assert!(
        store
            .throttle_check("bob", authmonkey::now())
            .unwrap()
            .is_none()
    );
    assert_eq!(run(&["user", "mfa-reset", "bob", "--config", &cfg_str]), 0);
    assert!(!store.find_user("bob").unwrap().unwrap().totp_enabled);
    assert!(store.list_webauthn_credentials(bob.id).unwrap().is_empty());
    assert!(
        store
            .session_user(&[1u8; 32], authmonkey::now())
            .unwrap()
            .is_none()
    );
    store
        .create_session(bob.id, &[2u8; 32], authmonkey::now(), 3600)
        .unwrap();
    assert_eq!(
        run(&["user", "sessions-revoke", "bob", "--config", &cfg_str]),
        0
    );
    assert!(
        store
            .session_user(&[2u8; 32], authmonkey::now())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        run(&["user", "enable", "bob", "off", "--config", &cfg_str]),
        0
    );
    assert!(!store.find_user("bob").unwrap().unwrap().enabled);
    std::fs::write(&pw_file, "new-bob-password\n").unwrap();
    assert_eq!(
        run(&[
            "user",
            "passwd",
            "bob",
            "--password-file",
            &pw_str,
            "--config",
            &cfg_str
        ]),
        0
    );
    assert!(crypto::verify_password(
        b"new-bob-password",
        &store.find_user("bob").unwrap().unwrap().password_hash
    ));
    assert_eq!(
        run(&["user", "rm", "bob", "--yes", "--config", &cfg_str]),
        0
    );
    assert!(store.find_user("bob").unwrap().is_none());
}

#[tokio::test]
async fn admin_user_directory_detail_and_actions() {
    let (router, store, _dir) = setup();
    let hash = crypto::hash_password(b"bob-password-1").unwrap();
    store
        .create_user("bob", &hash, "Bob Builder", "bob@example.com")
        .unwrap();
    store.add_group("bob", "staff").unwrap();
    let bob = store.find_user("bob").unwrap().unwrap();
    store
        .add_webauthn_credential("cred-bob", bob.id, "{}", "laptop")
        .unwrap();
    store
        .link_identity("github", "sub-b", bob.id, "bob@example.com")
        .unwrap();
    add_public_client(&store, "mcp-app", vec!["mcp"]);
    let now = authmonkey::now();
    store
        .grant_consent(bob.id, "mcp-app", &["mcp".to_string()])
        .unwrap();
    store
        .put_access_token("bob-token", Some(bob.id), "mcp-app", "mcp", "", now, 3600)
        .unwrap();
    store.create_session(bob.id, &[9u8; 32], now, 3600).unwrap();

    let admin_token = crypto::random_token().unwrap();
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &crypto::token_hash(&admin_token), now, 3600)
        .unwrap();
    let admin_cookie = format!("am_session={}", crypto::hex(&admin_token));

    // Search/filter directory.
    let resp = send(
        &router,
        "GET",
        "/admin?q=bob&status=enabled&mfa=yes",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("1 of 2 shown"), "page={page}");
    assert!(page.contains("/admin/users/bob"));
    let resp = send(
        &router,
        "GET",
        "/admin?q=does-not-exist",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    assert!(
        body_string(resp)
            .await
            .contains("No users match this search.")
    );

    // Detail page.
    let resp = send(
        &router,
        "GET",
        "/admin/users/bob",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let detail = body_string(resp).await;
    assert!(detail.contains("Bob Builder"));
    assert!(detail.contains("bob@example.com"));
    assert!(detail.contains("cred-bob"));
    assert!(detail.contains("github"));
    assert!(detail.contains("mcp-app"));
    assert!(detail.contains("staff"));
    let csrf = hidden_csrf(&detail);
    let headers = [
        ("cookie", admin_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];

    let resp = send(
        &router,
        "POST",
        "/admin/users/passkey-delete",
        &headers,
        &format!("csrf={csrf}&username=bob&id=cred-bob&next=%2Fadmin%2Fusers%2Fbob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "/admin/users/bob"
    );
    assert!(store.list_webauthn_credentials(bob.id).unwrap().is_empty());

    let resp = send(
        &router,
        "POST",
        "/admin/users/identity-unlink",
        &headers,
        &format!("csrf={csrf}&username=bob&source=github&next=%2Fadmin%2Fusers%2Fbob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.list_links(bob.id).unwrap().is_empty());

    let resp = send(
        &router,
        "POST",
        "/admin/users/app-revoke",
        &headers,
        &format!("csrf={csrf}&username=bob&client_id=mcp-app&next=%2Fadmin%2Fusers%2Fbob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(store.list_consents(bob.id).unwrap().is_empty());
    assert!(store.find_access_token("bob-token", now).unwrap().is_none());

    let resp = send(
        &router,
        "POST",
        "/admin/users/toggle",
        &headers,
        &format!("csrf={csrf}&username=bob&enabled=0&next=%2Fadmin%2Fusers%2Fbob"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        "/admin/users/bob"
    );
    assert!(!store.find_user("bob").unwrap().unwrap().enabled);

    // Unsafe next falls back to the admin root.
    let resp = send(
        &router,
        "POST",
        "/admin/users/toggle",
        &headers,
        &format!("csrf={csrf}&username=bob&enabled=1&next=%2F%2Fevil.example"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/admin");

    let resp = send(
        &router,
        "GET",
        "/admin/users/nope",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = send(&router, "GET", "/admin.js", &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("data-confirm"));
}

#[test]
fn postgres_backend_smoke() {
    let Ok(url) = std::env::var("AUTHMONKEY_TEST_POSTGRES") else {
        return;
    };
    let store = Store::open_postgres(&url).unwrap();
    let suffix = crypto::hex(&crypto::random_token().unwrap());
    let username = format!("pg{}", &suffix[..10]);
    let email = format!("{username}@example.com");
    let hash = crypto::hash_password(b"postgres-test-pw").unwrap();
    let id = store.create_user(&username, &hash, "PG", &email).unwrap();
    store.add_group(&username, "staff").unwrap();
    assert_eq!(store.find_user(&username).unwrap().unwrap().id, id);

    let (token_id, raw) = store.create_api_token("test", "read", "cli", 0).unwrap();
    let token_hash = crypto::hex(&crypto::token_hash(raw.as_bytes()));
    assert!(
        store
            .find_api_token(&token_hash, authmonkey::now())
            .unwrap()
            .is_some()
    );
    assert!(store.delete_api_token(token_id).unwrap());

    store.add_required_action(id, "accept_terms").unwrap();
    assert_eq!(
        store.list_required_actions(id).unwrap(),
        vec!["accept_terms".to_string()]
    );
    store.set_required_actions(id, &[]).unwrap();

    let now = authmonkey::now();
    let session_token = crypto::random_token().unwrap();
    let csrf = store
        .create_session_full(id, &session_token, now, 3600, "", "1.2.3.4", "ua-test")
        .unwrap();
    assert!(!csrf.is_empty());
    let sess = store.session_user(&session_token, now).unwrap().unwrap();
    assert_eq!(sess.ip, "1.2.3.4");
    assert!(
        store
            .list_user_sessions_meta(id)
            .unwrap()
            .iter()
            .any(|r| r.4 == "1.2.3.4")
    );

    store.audit("pg_test", &username, "", "").unwrap();
    assert!(store.latest_audit("pg_test").unwrap().is_some());
    store.delete_user(&username).unwrap();
    assert!(store.find_user(&username).unwrap().is_none());
}

#[test]
fn password_history_is_kept_and_pruned() {
    let (_router, store, _dir) = setup();
    let alice = store.find_user("alice").unwrap().unwrap();
    let original = alice.password_hash.clone();
    for i in 1..=5 {
        let hash = crypto::hash_password(format!("next-password-{i}").as_bytes()).unwrap();
        assert!(store.set_password_with_history("alice", &hash, 3).unwrap());
    }
    let history = store.password_history_hashes(alice.id, 10).unwrap();
    assert_eq!(history.len(), 3);
    assert!(!history.contains(&original));
}

#[test]
fn webhook_dispatch_delivers_signed_event() {
    use std::io::{Read, Write};
    let (_router, store, _dir) = setup();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        req
    });
    store
        .create_webhook(
            "hook",
            &format!("http://{addr}/hook"),
            "webhook-secret",
            "login_success",
            true,
        )
        .unwrap();
    authmonkey::webhooks::init_cursor(&store).unwrap();
    store
        .audit("login_success", "alice", "127.0.0.1", "")
        .unwrap();
    let delivered = authmonkey::webhooks::dispatch_once(&store).unwrap();
    assert_eq!(delivered, 1);
    let req = handle.join().unwrap();
    assert!(req.contains("X-AuthMonkey-Event: login_success"), "{req}");
    assert!(req.contains("X-AuthMonkey-Signature: sha256="), "{req}");
    let deliveries = store.list_webhook_deliveries(10).unwrap();
    assert!(
        deliveries
            .iter()
            .any(|d| d.event == "login_success" && d.status_code == 200 && d.delivered_at > 0)
    );
}

#[tokio::test]
async fn admin_api_and_impersonation_flow() {
    let (router, store, _dir) = setup();
    let (_, token) = store.create_api_token("admin", "admin", "root", 0).unwrap();
    let auth = format!("Bearer {token}");
    let json_headers = [
        ("authorization", auth.as_str()),
        ("content-type", "application/json"),
    ];

    let resp = send(
        &router,
        "GET",
        "/api/admin/v1/openapi.json",
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("/users"));

    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/users",
        &json_headers,
        r#"{"username":"apiuser","password":"api-password-123","display":"API User","email":"api@example.com","groups":["staff"],"required_actions":["accept_terms"]}"#,
    )
    .await;
    let status = resp.status();
    let text = body_string(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["user"]["username"], "apiuser");
    assert_eq!(body["user"]["required_actions"][0], "accept_terms");

    let resp = send(
        &router,
        "GET",
        "/api/admin/v1/users/apiuser",
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(body["user"]["email"], "api@example.com");

    let resp = send(
        &router,
        "PATCH",
        "/api/admin/v1/users/apiuser",
        &json_headers,
        r#"{"display":"Renamed","required_actions":[],"groups":["beta"]}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(body["user"]["display_name"], "Renamed");
    assert_eq!(body["user"]["groups"][0], "beta");

    let (_, read_token) = store.create_api_token("read", "read", "root", 0).unwrap();
    let read_auth = format!("Bearer {read_token}");
    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/users",
        &[
            ("authorization", read_auth.as_str()),
            ("content-type", "application/json"),
        ],
        r#"{"username":"nope","password":"nope-password-1"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/users/apiuser/password",
        &json_headers,
        r#"{"password":"reset-password-456"}"#,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(crypto::verify_password(
        b"reset-password-456",
        &store.find_user("apiuser").unwrap().unwrap().password_hash
    ));

    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/keys/rotate",
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        &router,
        "GET",
        "/api/admin/v1/keys",
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert!(body["keys"].as_array().unwrap().len() >= 2);

    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/webhooks",
        &json_headers,
        r#"{"name":"hook","url":"http://127.0.0.1:9/hook","events":"login_success"}"#,
    )
    .await;
    let status = resp.status();
    let text = body_string(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    let hook_id = body["id"].to_string();
    let resp = send(
        &router,
        "DELETE",
        &format!("/api/admin/v1/webhooks/{hook_id}"),
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = send(
        &router,
        "POST",
        "/api/admin/v1/users/alice/impersonate",
        &[("authorization", auth.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    let session_token = body["session_token"].as_str().unwrap();
    let cookie = format!("am_session={session_token}");
    let resp = send(
        &router,
        "GET",
        "/account",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Impersonating alice"));
}

#[tokio::test]
async fn invitation_and_required_actions_flow() {
    let (router, store, _dir) = setup();
    let alice = store.find_user("alice").unwrap().unwrap();
    let admin_token = crypto::random_token().unwrap();
    store
        .create_session(
            alice.id,
            &crypto::token_hash(&admin_token),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let admin_cookie = format!("am_session={}", crypto::hex(&admin_token));
    let resp = send(
        &router,
        "GET",
        "/admin",
        &[("cookie", admin_cookie.as_str())],
        "",
    )
    .await;
    let csrf = hidden_csrf(&body_string(resp).await);
    let headers = [
        ("cookie", admin_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let resp = send(
        &router,
        "POST",
        "/admin/invitations/create",
        &headers,
        &format!("csrf={csrf}&email=invitee%40example.com&groups=staff&next=%2Fadmin"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    let idx = page.find("/invite/").expect("invite link present") + "/invite/".len();
    let invite_token: String = page[idx..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    assert!(invite_token.len() >= 32);

    let resp = send(&router, "GET", &format!("/invite/{invite_token}"), &[], "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&resp, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(resp).await);
    let resp = send(
        &router,
        "POST",
        &format!("/invite/{invite_token}"),
        &login_headers(&csrf_cookie),
        &format!("username=invitee&display=Invitee&password=invite-pass-123&csrf={csrf}"),
    )
    .await;
    assert!(resp.status().is_redirection(), "{}", resp.status());
    let invitee = store.find_user("invitee").unwrap().unwrap();
    assert!(invitee.email_verified);
    assert_eq!(
        store.list_groups_for_username("invitee").unwrap(),
        vec!["staff".to_string()]
    );

    store
        .add_required_action(invitee.id, "accept_terms")
        .unwrap();
    let session = crypto::random_token().unwrap();
    store
        .create_session(
            invitee.id,
            &crypto::token_hash(&session),
            authmonkey::now(),
            3600,
        )
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&session));
    let resp = send(
        &router,
        "GET",
        "/account/required",
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("Accept terms of use"));
    let csrf = hidden_csrf(&page);
    let resp = send(
        &router,
        "POST",
        "/account/required/accept-terms",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={csrf}"),
    )
    .await;
    assert!(resp.status().is_redirection());
    assert!(store.list_required_actions(invitee.id).unwrap().is_empty());
}

#[tokio::test]
async fn oauth21_par_prompt_max_age_at_jwt_groups_and_resource_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    let secret = "par-client-secret-123";
    let secret_env = "AUTHMONKEY_TEST_PAR_SECRET";
    unsafe { std::env::set_var(secret_env, secret) };
    cfg.clients.push(authmonkey::config::OAuthClient {
        id: "par-app".into(),
        name: "PAR App".into(),
        secret_env: Some(secret_env.into()),
        redirect_uris: vec!["https://client.example.com/cb".into()],
        scopes: Some(vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "groups".into(),
            "offline_access".into(),
        ]),
        allow_client_credentials: Some(false),
        allow_introspect: Some(false),
        subject_type: None,
        backchannel_logout_uri: None,
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    store.add_group("alice", "devs").unwrap();
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    let router = web::router(app);

    // 1. Discovery + RFC 9728 Protected Resource Metadata.
    let meta: serde_json::Value = serde_json::from_str(
        &body_string(send(&router, "GET", "/.well-known/openid-configuration", &[], "").await)
            .await,
    )
    .unwrap();
    assert_eq!(
        meta["pushed_authorization_request_endpoint"],
        "http://127.0.0.1:7272/par"
    );
    assert_eq!(meta["authorization_response_iss_parameter_supported"], true);
    assert!(
        meta["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "groups")
    );
    assert!(
        meta["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "offline_access")
    );

    let prm: serde_json::Value = serde_json::from_str(
        &body_string(
            send(
                &router,
                "GET",
                "/.well-known/oauth-protected-resource",
                &[],
                "",
            )
            .await,
        )
        .await,
    )
    .unwrap();
    assert_eq!(prm["resource"], "http://127.0.0.1:7272");
    assert_eq!(prm["authorization_servers"][0], "http://127.0.0.1:7272");

    // 2. Push Authorization Request (RFC 9126).
    let (verifier, challenge) = pkce_pair();
    let redirect = "https%3A%2F%2Fclient.example.com%2Fcb";
    let par_body = format!(
        "client_id=par-app&client_secret={secret}&redirect_uri={redirect}&response_type=code&scope=openid%20profile%20email%20groups%20offline_access&code_challenge={challenge}&code_challenge_method=S256&state=st-par&nonce=n-par"
    );
    let par_resp = send(
        &router,
        "POST",
        "/par",
        &[("content-type", "application/x-www-form-urlencoded")],
        &par_body,
    )
    .await;
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par_json: serde_json::Value = serde_json::from_str(&body_string(par_resp).await).unwrap();
    let request_uri = par_json["request_uri"].as_str().unwrap().to_string();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));
    assert_eq!(par_json["expires_in"], 90);

    // 3. Create session & grant consent so PAR authorize immediately issues code with RFC 9207 `iss`.
    let alice = store.find_user("alice").unwrap().unwrap();
    let session = crypto::random_token().unwrap();
    let now = authmonkey::now();
    store
        .create_session(alice.id, &crypto::token_hash(&session), now - 120, 3600)
        .unwrap();
    let cookie = format!("am_session={}", crypto::hex(&session));
    store
        .grant_consent(
            alice.id,
            "par-app",
            &[
                "openid".into(),
                "profile".into(),
                "email".into(),
                "groups".into(),
                "offline_access".into(),
            ],
        )
        .unwrap();

    let encoded_uri = request_uri.replace(':', "%3A");
    let auth_resp = send(
        &router,
        "GET",
        &format!("/authorize?client_id=par-app&request_uri={encoded_uri}"),
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(auth_resp.status(), StatusCode::SEE_OTHER);
    let loc = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.contains("code="), "loc={loc}");
    assert!(loc.contains("state=st-par"), "loc={loc}");
    assert!(
        loc.contains("iss=http%3A//127.0.0.1%3A7272")
            || loc.contains("iss=http%3A%2F%2F127.0.0.1%3A7272"),
        "RFC 9207 iss missing: loc={loc}"
    );

    // Single-use PAR: reusing the same request_uri must fail.
    let replay_resp = send(
        &router,
        "GET",
        &format!("/authorize?client_id=par-app&request_uri={encoded_uri}"),
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    // Exchange code -> verify `at+jwt` header on access token and `groups` claim on ID token + /userinfo.
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let tok_resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={redirect}&client_id=par-app&client_secret={secret}&code_verifier={verifier}"
        ),
    )
    .await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok: serde_json::Value = serde_json::from_str(&body_string(tok_resp).await).unwrap();
    let access_token = tok["access_token"].as_str().unwrap();
    let id_token = tok["id_token"].as_str().unwrap();

    // Decode JWT headers to verify RFC 9068 `typ: "at+jwt"` vs OIDC `typ: "JWT"`.
    use base64::Engine as _;
    let at_hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(access_token.split('.').next().unwrap())
        .unwrap();
    let at_hdr: serde_json::Value = serde_json::from_slice(&at_hdr_bytes).unwrap();
    assert_eq!(at_hdr["typ"], "at+jwt");

    let id_hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id_token.split('.').next().unwrap())
        .unwrap();
    let id_hdr: serde_json::Value = serde_json::from_slice(&id_hdr_bytes).unwrap();
    assert_eq!(id_hdr["typ"], "JWT");

    let id_claims_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id_token.split('.').nth(1).unwrap())
        .unwrap();
    let id_claims: serde_json::Value = serde_json::from_slice(&id_claims_bytes).unwrap();
    assert_eq!(id_claims["groups"], serde_json::json!(["admins", "devs"]));

    // /userinfo includes groups when groups scope is granted.
    let ui_resp = send(
        &router,
        "GET",
        "/userinfo",
        &[("authorization", &format!("Bearer {access_token}"))],
        "",
    )
    .await;
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui: serde_json::Value = serde_json::from_str(&body_string(ui_resp).await).unwrap();
    assert_eq!(ui["groups"], serde_json::json!(["admins", "devs"]));

    // 4. OIDC prompt & max_age behaviors.
    // prompt=none without session -> redirect with error=login_required + iss.
    let p_none_unauth = send(
        &router,
        "GET",
        &format!(
            "/authorize?client_id=par-app&redirect_uri={redirect}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256&prompt=none&state=s1"
        ),
        &[],
        "",
    )
    .await;
    assert_eq!(p_none_unauth.status(), StatusCode::SEE_OTHER);
    let p_none_loc = p_none_unauth
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        p_none_loc.contains("error=login_required"),
        "loc={p_none_loc}"
    );
    assert!(p_none_loc.contains("iss="), "loc={p_none_loc}");

    // prompt=none with session older than max_age=30 -> error=login_required.
    let p_max_age = send(
        &router,
        "GET",
        &format!(
            "/authorize?client_id=par-app&redirect_uri={redirect}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256&prompt=none&max_age=30"
        ),
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(p_max_age.status(), StatusCode::SEE_OTHER);
    assert!(
        p_max_age
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=login_required")
    );

    // prompt=consent with already-granted consent -> renders consent page (200 OK).
    let p_consent = send(
        &router,
        "GET",
        &format!(
            "/authorize?client_id=par-app&redirect_uri={redirect}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256&prompt=consent"
        ),
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(p_consent.status(), StatusCode::OK);

    // prompt=login -> redirects to /login?reauth=1&rd=... (and /login?reauth=1 renders login form even with active session).
    let p_login = send(
        &router,
        "GET",
        &format!(
            "/authorize?client_id=par-app&redirect_uri={redirect}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256&prompt=login"
        ),
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(p_login.status(), StatusCode::SEE_OTHER);
    let login_loc = p_login
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        login_loc.starts_with("/login?reauth=1&rd="),
        "loc={login_loc}"
    );
    let reauth_page = send(
        &router,
        "GET",
        login_loc,
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(reauth_page.status(), StatusCode::OK);
}

#[tokio::test]
async fn cloudflare_access_policies_service_tokens_assertions_and_endpoints() {
    use authmonkey::config::{Policy, PolicyRule};
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.policies = vec![
        // Bypass public path on app.example.com
        Policy {
            host: "app.example.com".into(),
            paths: vec!["/public/*".into()],
            action: "bypass".into(),
            ..Default::default()
        },
        // Block admin secret path
        Policy {
            host: "app.example.com".into(),
            paths: vec!["/blocked/*".into()],
            action: "block".into(),
            ..Default::default()
        },
        // Main app policy: Include domain OR service token, Require CIDR, Exclude contractor email, CORS preflight bypass, 600s session
        Policy {
            host: "app.example.com".into(),
            action: "allow".into(),
            include: vec![PolicyRule {
                email_domains: vec!["example.com".into()],
                any_service_token: true,
                ..Default::default()
            }],
            require: vec![PolicyRule {
                cidrs: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
                ..Default::default()
            }],
            exclude: vec![PolicyRule {
                emails: vec!["contractor@example.com".into()],
                ..Default::default()
            }],
            cors_preflight_bypass: Some(true),
            session_duration_secs: Some(600),
            aud: Some("custom-app-aud-tag".into()),
            ..Default::default()
        },
        // Wildcard fallback for *.example.com
        Policy {
            host: "*.example.com".into(),
            groups: vec!["staff".into()],
            ..Default::default()
        },
    ];
    assert!(cfg.validate().is_ok());

    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    store.add_group("alice", "staff").unwrap();
    store
        .create_user("contractor", &hash, "Contractor", "contractor@example.com")
        .unwrap();
    let app = web::build_app(cfg, Arc::clone(&store)).unwrap();
    let router = web::router(app);

    // 1. Bypass policy allows unauthenticated access to /public/health.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/public/health"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. CORS preflight OPTIONS bypasses auth on app.example.com.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/api/data"),
            ("x-forwarded-method", "OPTIONS"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Block policy denies even authenticated users.
    let alice = store.find_user("alice").unwrap().unwrap();
    let now = authmonkey::now();
    let alice_tok = crypto::random_token().unwrap();
    store
        .create_session(alice.id, &crypto::token_hash(&alice_tok), now, 3600)
        .unwrap();
    let alice_cookie = format!("am_session={}", crypto::hex(&alice_tok));

    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/blocked/secret"),
            ("x-forwarded-for", "10.1.2.3"),
            ("cookie", alice_cookie.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Require CIDR rule: outside 10.0.0.0/8 is denied, inside is allowed + gets Cf-Access-Jwt-Assertion.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/dashboard"),
            ("x-forwarded-for", "192.168.1.5"),
            ("cookie", alice_cookie.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/dashboard"),
            ("x-forwarded-for", "10.20.30.40"),
            ("cookie", alice_cookie.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("cf-access-authenticated-user-email")
            .unwrap(),
        "alice@example.com"
    );
    let assertion = resp
        .headers()
        .get("cf-access-jwt-assertion")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    // Verify assertion JWT payload and /cdn-cgi/access/certs JWKS endpoint.
    let certs: serde_json::Value = serde_json::from_str(
        &body_string(send(&router, "GET", "/cdn-cgi/access/certs", &[], "").await).await,
    )
    .unwrap();
    assert!(!certs["keys"].as_array().unwrap().is_empty());
    use base64::Engine as _;
    let claims_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(assertion.split('.').nth(1).unwrap())
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&claims_bytes).unwrap();
    assert_eq!(claims["aud"], serde_json::json!(["custom-app-aud-tag"]));
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["type"], "app");

    // 5. Exclude rule denies contractor@example.com even from 10.0.0.0/8.
    let contractor = store.find_user("contractor").unwrap().unwrap();
    let c_tok = crypto::random_token().unwrap();
    store
        .create_session(contractor.id, &crypto::token_hash(&c_tok), now, 3600)
        .unwrap();
    let c_cookie = format!("am_session={}", crypto::hex(&c_tok));
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-for", "10.1.1.1"),
            ("cookie", c_cookie.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 6. Wildcard host *.example.com matches sub.example.com.
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "sub.example.com"),
            ("cookie", alice_cookie.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // 7. Per-app session_duration_secs (600s): older session rejected with 401.
    let old_tok = crypto::random_token().unwrap();
    store
        .create_session(alice.id, &crypto::token_hash(&old_tok), now - 900, 3600)
        .unwrap();
    let old_cookie = format!("am_session={}", crypto::hex(&old_tok));
    let resp = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-for", "10.1.1.1"),
            ("cookie", old_cookie.as_str()),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 8. Admin API Service Token CRUD + M2M /verify auth with CF-Access-Client-Id/Secret.
    let (_, api_tok) = store.create_api_token("ci", "admin", "alice", 0).unwrap();
    let auth_hdr = format!("Bearer {api_tok}");
    let create_st = send(
        &router,
        "POST",
        "/api/admin/v1/service-tokens",
        &[
            ("authorization", auth_hdr.as_str()),
            ("content-type", "application/json"),
        ],
        r#"{"name":"ci-runner","expires_in_days":30}"#,
    )
    .await;
    assert_eq!(create_st.status(), StatusCode::CREATED);
    let st_json: serde_json::Value = serde_json::from_str(&body_string(create_st).await).unwrap();
    let st_id_num = st_json["id"].as_i64().unwrap();
    let st_client_id = st_json["client_id"].as_str().unwrap();
    let st_client_secret = st_json["client_secret"].as_str().unwrap();

    // Service token passes /verify when matching IPv6 CIDR in Require rule.
    let st_verify = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-for", "2001:db8::42"),
            ("cf-access-client-id", st_client_id),
            ("cf-access-client-secret", st_client_secret),
        ],
        "",
    )
    .await;
    assert_eq!(st_verify.status(), StatusCode::OK);
    assert!(st_verify.headers().contains_key("cf-access-jwt-assertion"));
    let st_body: serde_json::Value = serde_json::from_str(&body_string(st_verify).await).unwrap();
    assert_eq!(st_body["common_name"], st_client_id);

    // Revoke service token -> /verify rejects it.
    let del_st = send(
        &router,
        "DELETE",
        &format!("/api/admin/v1/service-tokens/{st_id_num}"),
        &[("authorization", auth_hdr.as_str())],
        "",
    )
    .await;
    assert_eq!(del_st.status(), StatusCode::OK);
    let st_verify_after = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-for", "2001:db8::42"),
            ("cf-access-client-id", st_client_id),
            ("cf-access-client-secret", st_client_secret),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(st_verify_after.status(), StatusCode::UNAUTHORIZED);

    // 9. /cdn-cgi/access/get-identity and /cdn-cgi/access/logout.
    let ident = send(
        &router,
        "GET",
        "/cdn-cgi/access/get-identity",
        &[("cookie", alice_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(ident.status(), StatusCode::OK);
    let ident_json: serde_json::Value = serde_json::from_str(&body_string(ident).await).unwrap();
    assert_eq!(ident_json["email"], "alice@example.com");
    assert_eq!(ident_json["groups"], serde_json::json!(["admins", "staff"]));

    let logout = send(
        &router,
        "GET",
        "/cdn-cgi/access/logout?returnTo=%2Flogin",
        &[("cookie", alice_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    let ident_after = send(
        &router,
        "GET",
        "/cdn-cgi/access/get-identity",
        &[("cookie", alice_cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(ident_after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_cors_subpath_metadata_loopback_and_oidc_pairwise() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.clients.push(authmonkey::config::OAuthClient {
        id: "mcp-loopback".into(),
        name: "MCP Loopback Client".into(),
        secret_env: None,
        redirect_uris: vec!["http://127.0.0.1/callback".into()],
        scopes: Some(vec![
            "openid".into(),
            "profile".into(),
            "email".into(),
            "mcp".into(),
        ]),
        allow_client_credentials: Some(false),
        allow_introspect: Some(false),
        subject_type: Some("pairwise".into()),
        backchannel_logout_uri: None,
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // 1. CORS preflight on MCP OAuth discovery & token endpoints.
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource",
        "/token",
        "/register",
    ] {
        let resp = send(&router, "OPTIONS", path, &[], "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT, "OPTIONS {path}");
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        let allow_hdrs = resp
            .headers()
            .get("access-control-allow-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(allow_hdrs.contains("MCP-Protocol-Version"));
    }

    // 2. RFC 9728 sub-path protected resource metadata.
    let prm = send(
        &router,
        "GET",
        "/.well-known/oauth-protected-resource/mcp/v1",
        &[],
        "",
    )
    .await;
    assert_eq!(prm.status(), StatusCode::OK);
    let prm_json: serde_json::Value = serde_json::from_str(&body_string(prm).await).unwrap();
    assert_eq!(prm_json["resource"], "http://127.0.0.1:7272/mcp/v1");

    // 3. RFC 8252 loopback dynamic port + PKCE + pairwise subject + at_hash + auth_time.
    let token = crypto::random_token().unwrap();
    let token_hash = crypto::token_hash(&token);
    let alice = store.find_user("alice").unwrap().unwrap();
    store
        .create_session(alice.id, &token_hash, authmonkey::now(), 3600)
        .unwrap();
    let session_cookie = format!("am_session={}", crypto::hex(&token));
    let verifier = "v".repeat(64);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let dynamic_redirect = "http://127.0.0.1:49152/callback";
    let dynamic_redirect_enc = "http%3A%2F%2F127.0.0.1%3A49152%2Fcallback";
    let auth_url = format!(
        "/authorize?client_id=mcp-loopback&redirect_uri={dynamic_redirect_enc}&response_type=code&scope=openid%20mcp&code_challenge={challenge}&code_challenge_method=S256"
    );
    let get_auth = send(
        &router,
        "GET",
        &auth_url,
        &[("cookie", &session_cookie)],
        "",
    )
    .await;
    assert_eq!(get_auth.status(), StatusCode::OK);
    let html = body_string(get_auth).await;
    let csrf = hidden_csrf(&html);

    let post_auth = send(
        &router,
        "POST",
        "/authorize",
        &[
            ("cookie", &session_cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!(
            "csrf={csrf}&client_id=mcp-loopback&redirect_uri={dynamic_redirect_enc}&scope=openid%20mcp&code_challenge={challenge}&code_challenge_method=S256&decision=allow"
        ),
    )
    .await;
    assert_eq!(post_auth.status(), StatusCode::SEE_OTHER);
    let loc = post_auth
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.starts_with(dynamic_redirect));
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let tok_resp = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!(
            "grant_type=authorization_code&client_id=mcp-loopback&redirect_uri={dynamic_redirect_enc}&code={code}&code_verifier={verifier}"
        ),
    )
    .await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: serde_json::Value = serde_json::from_str(&body_string(tok_resp).await).unwrap();
    let id_token = tok_json["id_token"].as_str().unwrap();
    let payload_b64 = id_token.split('.').nth(1).unwrap();
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert!(claims["at_hash"].is_string());
    assert!(claims["auth_time"].is_i64());
    // Pairwise sub must NOT equal raw username "alice".
    assert_ne!(claims["sub"].as_str().unwrap(), "alice");
}

#[tokio::test]
async fn geo_ip_restrictions_turnstile_cf_cookie_apps_and_admin_ui() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.security.country_allowlist = vec!["US".into(), "HK".into()];
    cfg.security.country_denylist = vec!["KP".into()];
    cfg.security.ip_denylist = vec!["198.51.100.0/24".into()];
    cfg.policies = vec![authmonkey::config::Policy {
        host: "app.example.com".into(),
        action: "allow".into(),
        include: vec![authmonkey::config::PolicyRule {
            groups: vec!["admins".into()],
            countries: vec!["HK".into()],
            mtls_cn: vec!["alice-client".into()],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // 1. Blocked country gets 403 on normal paths, but /healthz bypasses.
    let blocked_cc = send(
        &router,
        "GET",
        "/login",
        &[("cf-ipcountry", "KP"), ("cf-connecting-ip", "203.0.113.10")],
        "",
    )
    .await;
    assert_eq!(blocked_cc.status(), StatusCode::FORBIDDEN);

    let not_allowed_cc = send(
        &router,
        "GET",
        "/login",
        &[("cf-ipcountry", "FR"), ("cf-connecting-ip", "203.0.113.10")],
        "",
    )
    .await;
    assert_eq!(not_allowed_cc.status(), StatusCode::FORBIDDEN);

    let blocked_ip = send(
        &router,
        "GET",
        "/login",
        &[
            ("cf-ipcountry", "US"),
            ("cf-connecting-ip", "198.51.100.42"),
        ],
        "",
    )
    .await;
    assert_eq!(blocked_ip.status(), StatusCode::FORBIDDEN);

    let healthz = send(
        &router,
        "GET",
        "/healthz",
        &[
            ("cf-ipcountry", "KP"),
            ("cf-connecting-ip", "198.51.100.42"),
        ],
        "",
    )
    .await;
    assert_eq!(healthz.status(), StatusCode::OK);

    // 2. Allowed country + IP can log in, receives CF_Authorization cookie, and can use /apps & /admin.
    let login_page = send(
        &router,
        "GET",
        "/login",
        &[("cf-ipcountry", "HK"), ("cf-connecting-ip", "203.0.113.10")],
        "",
    )
    .await;
    assert_eq!(login_page.status(), StatusCode::OK);
    let login_csrf_cookie = cookie_pair(set_cookie(&login_page, "am_csrf").unwrap());
    let html = body_string(login_page).await;
    let csrf = hidden_csrf(&html);

    let login_post = send(
        &router,
        "POST",
        "/login",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &login_csrf_cookie),
        ],
        &format!("username=alice&password=correct+horse+battery&rd=/&csrf={csrf}"),
    )
    .await;
    assert_eq!(login_post.status(), StatusCode::SEE_OTHER);
    let session_cookie = cookie_pair(set_cookie(&login_post, "am_session").unwrap());
    let cf_auth_cookie = cookie_pair(
        set_cookie(&login_post, "CF_Authorization")
            .expect("CF_Authorization cookie should be set on login"),
    );

    // 3. /api/verify accepts CF_Authorization cookie alone (without am_session).
    let verify_cf = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("x-forwarded-host", "app.example.com"),
            ("cookie", &cf_auth_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(verify_cf.status(), StatusCode::OK);

    // 4. App Launcher (/apps) lists app.example.com for alice.
    let apps = send(
        &router,
        "GET",
        "/apps",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("cookie", &session_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(apps.status(), StatusCode::OK);
    let apps_html = body_string(apps).await;
    assert!(apps_html.contains("app.example.com"));

    // 5. Admin console renders Service Tokens & Policies sections and creates/revokes a service token.
    let admin = send(
        &router,
        "GET",
        "/admin",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("cookie", &session_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(admin.status(), StatusCode::OK);
    let admin_html = body_string(admin).await;
    assert!(admin_html.contains("Service tokens"));
    assert!(admin_html.contains("app.example.com"));
    let admin_csrf = hidden_csrf(&admin_html);

    let create_st = send(
        &router,
        "POST",
        "/admin/service-tokens/create",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("cookie", &session_cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={admin_csrf}&name=ci-bot&ttl_days=30"),
    )
    .await;
    assert_eq!(create_st.status(), StatusCode::OK);
    let st_html = body_string(create_st).await;
    assert!(st_html.contains("CF-Access-Client-Id: amst_"));
    assert!(st_html.contains("CF-Access-Client-Secret:"));

    let tokens = store.list_service_tokens().unwrap();
    assert_eq!(tokens.len(), 1);
    let del_st = send(
        &router,
        "POST",
        "/admin/service-tokens/delete",
        &[
            ("cf-ipcountry", "HK"),
            ("cf-connecting-ip", "203.0.113.10"),
            ("cookie", &session_cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &format!("csrf={admin_csrf}&id={}", tokens[0].id),
    )
    .await;
    assert_eq!(del_st.status(), StatusCode::SEE_OTHER);
    assert!(store.list_service_tokens().unwrap().is_empty());
}

#[tokio::test]
async fn turnstile_widget_and_validation_and_config_checks() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.security.turnstile = Some(authmonkey::config::TurnstileConfig {
        enabled: Some(true),
        site_key: "1x00000000000000000000AA".into(),
        secret_key_env: Some("AUTHMONKEY_TEST_TURNSTILE_SECRET".into()),
        verify_url: None,
    });
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let router = web::router(web::build_app(cfg.clone(), Arc::clone(&store)).unwrap());

    // Login page renders Turnstile widget.
    let get_login = send(&router, "GET", "/login", &[], "").await;
    assert_eq!(get_login.status(), StatusCode::OK);
    let csrf_cookie = cookie_pair(set_cookie(&get_login, "am_csrf").unwrap());
    let html = body_string(get_login).await;
    assert!(html.contains("cf-turnstile"));
    assert!(html.contains("1x00000000000000000000AA"));
    let csrf = hidden_csrf(&html);

    // Submitting login without cf-turnstile-response returns 400.
    let post_login = send(
        &router,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &csrf_cookie),
        ],
        &format!("username=alice&password=secret&rd=/&csrf={csrf}"),
    )
    .await;
    assert_eq!(post_login.status(), StatusCode::BAD_REQUEST);
    let err_html = body_string(post_login).await;
    assert!(err_html.contains("human verification"));

    // Config validation: accept mysql:// and d1://, reject invalid country code.
    let mut c_mysql = test_config(dir.path());
    c_mysql.database_url = Some("mysql://u:p@localhost:3306/db".into());
    assert!(c_mysql.validate().is_ok());

    let mut c_d1 = test_config(dir.path());
    c_d1.database_url = Some("d1://acct123/db456".into());
    assert!(c_d1.validate().is_ok());

    let mut c_bad_cc = test_config(dir.path());
    c_bad_cc.security.country_allowlist = vec!["INVALID".into()];
    assert!(c_bad_cc.validate().is_err());

    // Disabled cache is a clean no-op.
    let cache = authmonkey::cache::Cache::disabled();
    assert!(!cache.is_enabled());
    assert_eq!(cache.backend_name(), "none");
    assert!(cache.ping().is_ok());
    assert!(cache.get("k").unwrap().is_none());
}

#[tokio::test]
async fn p0_to_p3_hardening_device_flow_rat_ssrf_and_group_map() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.security.country_denylist = vec!["T1".into()];
    cfg.policies = vec![authmonkey::config::Policy {
        host: "app.example.com".into(),
        action: "allow".into(),
        include: vec![authmonkey::config::PolicyRule {
            groups: vec!["admins".into()],
            ..Default::default()
        }],
        ..Default::default()
    }];
    assert!(cfg.validate().is_ok());
    let store = Arc::new(Store::open(&cfg.database).unwrap());
    let hash = crypto::hash_password(b"correct horse battery").unwrap();
    store
        .create_user("alice", &hash, "Alice", "alice@example.com")
        .unwrap();
    store.add_group("alice", "admins").unwrap();
    let router = web::router(web::build_app(cfg, Arc::clone(&store)).unwrap());

    // 1. Tor country code "T1" is blocked when in country_denylist.
    let tor_resp = send(&router, "GET", "/login", &[("cf-ipcountry", "T1")], "").await;
    assert_eq!(tor_resp.status(), StatusCode::FORBIDDEN);

    // 2. RFC 7592: DCR returns registration_access_token; GET/DELETE require Bearer RAT.
    let dcr_resp = send(
        &router,
        "POST",
        "/register",
        &[("content-type", "application/json")],
        r#"{"client_name":"CLI Device","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"none","scope":"openid profile mcp"}"#,
    )
    .await;
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr_json: serde_json::Value = serde_json::from_str(&body_string(dcr_resp).await).unwrap();
    let client_id = dcr_json["client_id"].as_str().unwrap().to_string();
    let rat = dcr_json["registration_access_token"]
        .as_str()
        .expect("DCR must return registration_access_token")
        .to_string();

    // Unauthenticated GET /register/{id} is rejected (401).
    let no_auth = send(&router, "GET", &format!("/register/{client_id}"), &[], "").await;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    // Valid Bearer RAT succeeds.
    let auth_hdr = format!("Bearer {rat}");
    let with_rat = send(
        &router,
        "GET",
        &format!("/register/{client_id}"),
        &[("authorization", &auth_hdr)],
        "",
    )
    .await;
    assert_eq!(with_rat.status(), StatusCode::OK);

    // 3. RFC 8628 Device Authorization Grant end-to-end.
    let da_resp = send(
        &router,
        "POST",
        "/device_authorization",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!("client_id={client_id}&scope=openid+profile+mcp"),
    )
    .await;
    assert_eq!(da_resp.status(), StatusCode::OK);
    let da_json: serde_json::Value = serde_json::from_str(&body_string(da_resp).await).unwrap();
    let device_code = da_json["device_code"].as_str().unwrap().to_string();
    let user_code = da_json["user_code"].as_str().unwrap().to_string();

    // Polling before approval returns authorization_pending.
    let poll_pending = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id={client_id}&device_code={device_code}"
        ),
    )
    .await;
    assert_eq!(poll_pending.status(), StatusCode::BAD_REQUEST);
    assert!(
        body_string(poll_pending)
            .await
            .contains("authorization_pending")
    );

    // Login as alice, approve device code on /device, then poll again -> tokens issued!
    let login_page = send(&router, "GET", "/login", &[], "").await;
    let csrf_cookie = cookie_pair(set_cookie(&login_page, "am_csrf").unwrap());
    let csrf = hidden_csrf(&body_string(login_page).await);
    let login_post = send(
        &router,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &csrf_cookie),
        ],
        &format!("username=alice&password=correct+horse+battery&rd=/&csrf={csrf}"),
    )
    .await;
    assert_eq!(login_post.status(), StatusCode::SEE_OTHER);
    let session_cookie = cookie_pair(set_cookie(&login_post, "am_session").unwrap());
    let cf_auth_cookie = cookie_pair(set_cookie(&login_post, "CF_Authorization").unwrap());

    let dev_get = send(
        &router,
        "GET",
        &format!("/device?user_code={user_code}"),
        &[("cookie", &session_cookie)],
        "",
    )
    .await;
    assert_eq!(dev_get.status(), StatusCode::OK);
    let dev_csrf = hidden_csrf(&body_string(dev_get).await);
    let dev_post = send(
        &router,
        "POST",
        "/device",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &session_cookie),
        ],
        &format!("csrf={dev_csrf}&user_code={user_code}&decision=allow"),
    )
    .await;
    assert_eq!(dev_post.status(), StatusCode::OK);
    assert!(body_string(dev_post).await.contains("Device approved"));

    let poll_ok = send(
        &router,
        "POST",
        "/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id={client_id}&device_code={device_code}"
        ),
    )
    .await;
    assert_eq!(poll_ok.status(), StatusCode::OK);
    let tok_json: serde_json::Value = serde_json::from_str(&body_string(poll_ok).await).unwrap();
    assert!(tok_json["access_token"].as_str().is_some());
    assert!(tok_json["id_token"].as_str().is_some());

    // 4. CF_Authorization revocation: once alice's DB sessions are revoked, CF_Authorization alone is rejected on /api/verify.
    let v_ok = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("cookie", &cf_auth_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(v_ok.status(), StatusCode::OK);
    let alice = store.find_user("alice").unwrap().unwrap();
    store.delete_all_sessions(alice.id).unwrap();
    let v_revoked = send(
        &router,
        "GET",
        "/api/verify",
        &[
            ("x-forwarded-host", "app.example.com"),
            ("cookie", &cf_auth_cookie),
        ],
        "",
    )
    .await;
    assert_eq!(v_revoked.status(), StatusCode::UNAUTHORIZED);

    // 5. Webhook SSRF guard rejects private/metadata IPs.
    assert!(authmonkey::webhooks::is_safe_webhook_url("https://hooks.example.com/ev").is_ok());
    assert!(authmonkey::webhooks::is_safe_webhook_url("https://169.254.169.254/latest").is_err());
    assert!(authmonkey::webhooks::is_safe_webhook_url("https://10.0.0.1/hook").is_err());

    // 6. Upstream group_map maps OIDC groups to local AuthMonkey groups.
    let mut gmap = std::collections::BTreeMap::new();
    gmap.insert("engineering".into(), "devs".into());
    let src = authmonkey::config::OAuthSource {
        id: "corp".into(),
        label: "Corp".into(),
        kind: "oidc".into(),
        discovery_url: Some("https://corp.example.com".into()),
        client_id: "cid".into(),
        client_secret_env: "UNUSED".into(),
        scopes: None,
        auto_provision: Some(true),
        default_groups: Some(vec!["staff".into()]),
        groups_claim: Some("groups".into()),
        group_map: gmap,
    };
    let ident = authmonkey::oauth::UpstreamIdentity {
        subject: "sub-bob".into(),
        email: Some("bob@example.com".into()),
        email_verified: true,
        name: "Bob".into(),
        groups: vec!["engineering".into(), "unmapped".into()],
    };
    let mapped = authmonkey::oauth::map_identity(&store, &src, &ident).unwrap();
    assert!(matches!(mapped, authmonkey::oauth::Mapped::User { .. }));
    let bob_groups = store.list_groups_for_username("bob").unwrap();
    assert!(bob_groups.contains(&"staff".to_string()));
    assert!(bob_groups.contains(&"devs".to_string()));
}
