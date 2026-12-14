use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use gatekeeper::config::Config;
use gatekeeper::crypto;
use gatekeeper::store::{Store, StoreError};
use gatekeeper::web;
use http_body_util::BodyExt;
use tower::ServiceExt;

fn test_config(dir: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        database: dir.join("gatekeeper.db"),
        public_url: "http://127.0.0.1:7272".into(),
        cookie_domain: Some("example.com".into()),
        session_ttl_secs: 3600,
        secure_cookies: Some(false),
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
    let csrf_cookie = cookie_pair(set_cookie(&resp, "gk_csrf").unwrap());
    assert!(csrf_cookie.starts_with("gk_csrf="));
    assert!(set_cookie(&resp, "gk_csrf").unwrap().contains("HttpOnly"));
    let csrf = hidden_csrf(&body_string(resp).await);
    assert_eq!(csrf_cookie, format!("gk_csrf={csrf}"));
    assert!(body_contains_rd_marker(&csrf)); // hex token, no surprises

    // CSRF mismatch is rejected outright.
    let form = format!("username=alice&password=x&csrf=deadbeef&rd=/");
    let resp = send(
        &router,
        "POST",
        "/login",
        &login_headers(&csrf_cookie),
        &form,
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
    let session_cookie = set_cookie(&resp, "gk_session").unwrap().to_string();
    assert!(session_cookie.contains("HttpOnly") && session_cookie.contains("SameSite=Lax"));
    let token = session_cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("gk_session=")
        .to_string();

    // Verify with the session -> identity headers for the proxy to copy.
    let cookie = format!("gk_session={token}");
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
    let csrf_cookie = cookie_pair(set_cookie(&resp, "gk_csrf").unwrap());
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
    let csrf_cookie = cookie_pair(set_cookie(&resp, "gk_csrf").unwrap());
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
        .throttle_fail("carol", 5 + gatekeeper::store::THROTTLE_WINDOW_SECS + 1)
        .unwrap();
    assert_eq!(store.throttle_check("carol", 100_000).unwrap(), None);
}

#[tokio::test]
async fn duplicate_usernames_rejected() {
    let (_router, store, _dir) = setup();
    let hash = crypto::hash_password(b"password-abc").unwrap();
    let err = store.create_user("alice", &hash, "", "").unwrap_err();
    assert!(matches!(err, StoreError::UsernameTaken));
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
    assert_eq!(web::safe_rd("https://app.example.com/", None), "/");
    assert_eq!(web::safe_rd("javascript:alert(1)", dom), "/");
}
