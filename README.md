# authmonkey

A small self-hosted identity provider in Rust, with its own user database,
designed to sit in front of everything on an OPNsense box.

Milestone 1 (this repo) is a **forward-auth gate**: a login portal plus a
verify endpoint that a reverse proxy calls before serving any app. Milestone 2
adds an OIDC issuer (discovery, authorize, token, JWKS) for apps that do their
own login. The planned [os-authmonkey plugin](#opnsense-plugin) wraps this
service in OPNsense GUI pages.

## Why this shape

Upstream OPNsense plugin rules require plugins to integrate an existing
service available in FreeBSD ports, with a small reviewable codebase — a
from-scratch IdP does not fit inside a plugin. It also should not live inside
the firewall's privileged PHP stack: a login-page bug there is a firewall
compromise. So:

- the service is an ordinary standalone binary (single static Rust binary,
  SQLite storage), runnable on the box or anywhere;
- the plugin is a thin OPNsense wrapper (GUI pages, service control, Caddy
  wiring) that manages the service;
- enforcement already exists: the `os-caddy` plugin ships Forward Auth, so no
  proxy work is needed beyond pointing it at this service.

Decision log: Rust chosen (2026-12-14); own code and own user database — kept
separate from OPNsense's `config.xml` users so firewall admins and app logins
do not mix; scope starts with forward-auth for HTTPS apps, VPN/Wi-Fi logins
come later through core's SSO provider hook.

## Layout

```
src/main.rs      CLI entry point (tracing init, dispatch)
src/cli.rs       serve, check, user add/passwd/rm/list
src/config.rs    TOML + AUTHMONKEY_* env config, validation
src/db.rs        SQLite open, PRAGMAs, migrations (PRAGMA user_version)
src/store.rs     users, groups, sessions, throttles, audit (one Mutex<Connection>)
src/crypto.rs    Argon2id hashing, token generation, SHA-256 token digests
src/web.rs       axum router, handlers, forward-auth contract
templates/       askama HTML pages + stylesheet
tests/           store and HTTP-level integration tests
```

## Quickstart (local)

```sh
cargo build
authmonkey check
printf '%s\n' 'a-long-password' | authmonkey user add alice --group admins
authmonkey serve                     # config from ./authmonkey.toml + env
```

Passwords are read from stdin, one line; the CLI refuses a TTY so nothing
echoes. `authmonkey user list --json` emits machine-readable rows for the
plugin's PHP layer.

## Configuration

File (`--config PATH`, default `./authmonkey.toml`), overridden by
`AUTHMONKEY_*` environment variables:

| key                | env                         | default                  | meaning |
|--------------------|-----------------------------|--------------------------|---------|
| `listen`           | `AUTHMONKEY_LISTEN`         | `127.0.0.1:7272`         | bind address; keep it loopback-only |
| `database`         | `AUTHMONKEY_DATABASE`       | `authmonkey.db`          | SQLite file (0600, parent dir 0700) |
| `public_url`       | `AUTHMONKEY_PUBLIC_URL`     | `http://127.0.0.1:7272`  | portal base URL, no path |
| `cookie_domain`    | `AUTHMONKEY_COOKIE_DOMAIN`  | unset                    | parent domain for the session cookie and redirect allow-list |
| `session_ttl_secs` | `AUTHMONKEY_SESSION_TTL_SECS` | `43200`                | absolute session lifetime (min 300) |
| `secure_cookies`   | `AUTHMONKEY_SECURE_COOKIES` | https ? true : false     | forces the `__Secure-` cookie name |

## Forward-auth contract

Configure Caddy (the OPNsense `os-caddy` plugin exposes exactly this):

```caddyfile
app1.example.com {
    handle {
        forward_auth 127.0.0.1:7272 {
            uri /api/verify
            copy_headers Remote-User Remote-Groups Remote-Name Remote-Email
        }
        reverse_proxy 192.168.10.1:8080
    }
}
```

- `GET /api/verify` with a valid session returns **2xx** plus `Remote-User`,
  `Remote-Groups` (comma-separated), `Remote-Name`, `Remote-Email`.
- Otherwise the response is copied back to the client: browser GETs get a
  **303** to `{public_url}/login?rd=<original URL>`; API clients (non-GET
  methods, XHR, or no `text/html` in `Accept`) get a bare **401** JSON body.
- Unauthenticated redirects land back on `rd` only if its host equals
  `cookie_domain` or a subdomain of it — anything else falls back to `/`, so
  the portal cannot be used as an open redirect.
- Never expose `listen` beyond loopback; only the proxy should reach it.

## Security notes

- Argon2id with OWASP parameters (19 MiB, 2 iterations, 1 lane), run under a
  concurrency cap so parallel logins cannot exhaust the box; overloads answer
  503 instead of counting as failures.
- Session cookies store only a SHA-256 digest of a 256-bit random token;
  HttpOnly, SameSite=Lax, Secure (auto by `public_url` scheme), parent-domain
  scoped so every app behind the gate shares the session.
- Login: double-submit CSRF token, Origin check, per-account lockout with
  exponential backoff (5 failures, 15 s doubling, 15 min cap), dummy hash
  verification for unknown users so timing does not reveal account existence.
- Disabled users fail closed, including mid-session.
- Pages: strict CSP (`default-src 'none'`, no JS), nosniff, DENY frames,
  no-referrer; `no-store` on everything authenticated.
- Audit table records login success/failure (with lockout and disabled-user
  detail), and logout.

Known gaps, deliberately out of milestone 1: per-app authorization policies
(host → group rules), OIDC issuer, MFA/WebAuthn, audit pruning, password
reset flows, admin web UI (the OPNsense plugin pages will cover it).

## External login providers (Google, GitHub, any OIDC)

Authentik-style "sources": each one is a button on the login page. Configure
them in `[[sources]]` (see `deploy/authmonkey.toml.example`); secrets come
from the environment via `client_secret_env`, never from the TOML file.

- `type = "google"` and `type = "github"` are presets (endpoints + scopes).
- `type = "oidc"` works with **any** discovery-capable provider — Entra ID,
  Okta, GitLab, Authentik, Pocket ID, Keycloak — the same mechanism Authentik
  uses for its generic OAuth source.
- Flow: authorization-code with PKCE (where supported; GitHub has no PKCE),
  identity from the provider's user-info endpoint over the token obtained
  directly from its token endpoint.
- Mapping: linked subject first, then an existing enabled account by verified
  e-mail, then (if `auto_provision`) a fresh local user in the source's
  `default_groups` with an empty password hash (no password login possible).
  The provider callback URL is
  `{public_url}/login/oauth/<source-id>/callback`.
- SAML is out of scope; SAML-only vendors need an OIDC-capable bridge.

## Per-app access policy

A `[[policies]]` entry binds a proxy host to the groups allowed through it:

```toml
[[policies]]
host = "admin.example.com"
groups = ["admins"]
```

Unlisted hosts only require a valid session. Port suffixes on
`X-Forwarded-Host` are ignored; the check runs inside `verify`, so it holds
for every request through Caddy.

## Identity model (better-auth parity)

| capability | status |
|---|---|
| username/password | yes (Argon2id, lockout, CSRF, Origin check) |
| email/password (e-mail as identifier) | yes |
| Google / GitHub / any OIDC IdP | yes (`[[sources]]`) |
| magic-link e-mail login | yes (`magic_links` + `[smtp]`, single-use, 15 min) |
| self-service portal | yes (`/account`: password, sessions, authorized apps, linked identities) |
| OAuth 2.1 / OIDC authorization server | yes (for MCP and any OAuth client) |
| dynamic client registration (RFC 7591) | yes |
| refresh-token rotation + reuse detection | yes |
| TOTP 2FA (authenticator apps) | yes (enroll at /account/totp, challenge after password login) |
| passkeys/WebAuthn, email OTP codes | **not yet** (open) |

## OAuth/OIDC authorization server (the MCP story)

AuthMonkey is the single identity provider for everything on the box,
including MCP servers hosted by the other plugins:

- `GET /.well-known/oauth-authorization-server` (and `/openid-configuration`)
  publishes authorization/token/registration/introspection/revocation
  endpoints, `code_challenge_methods_supported: ["S256"]` (MCP clients refuse
  servers without this), and supported scopes.
- `GET/POST /authorize` shows the consent screen — "Authorize <app> on your
  account?" — and returns a code bound to the PKCE challenge. Consent is
  remembered per user+client until revoked.
- `POST /token` implements `authorization_code` (PKCE enforced), `refresh_token`
  (rotating, with reuse detection that revokes the whole family) and
  `client_credentials` for confidential clients.
- `POST /register` is RFC 7591 dynamic client registration (`gk-…` ids), which
  is how MCP clients self-register. Disable with `dynamic_registration = false`.
- `POST /introspect` (RFC 7662) lets resource servers — your MCP servers —
  validate bearer tokens with their client credentials. Set
  `allow_introspect = true` on those clients.
- `POST /revoke` (RFC 7009) revokes a token or its whole family.

MCP server integration sketch (any language, from the MCP plugin):

```sh
curl -s -u mcp-files:$SECRET -d "token=$BEARER" https://auth.example.com/introspect
# -> {"active":true,"sub":"andy","scope":"mcp","client_id":"gk-…","exp":…}
```

Access tokens are opaque random values stored as SHA-256 digests; the
introspection call above is the only way to validate them (no JWT/JWKS yet —
introspection is what the MCP authorization spec expects from resource
servers anyway).

## Self-service portal

`/account` (session required) shows profile, groups and:

- change your own password (current password verified; other sessions are
  signed out on success),
- list and sign out sessions (individually or everywhere),
- list authorized applications and revoke them (this deletes the consent and
  all tokens for that user+client),
- unlink external identities (refused while the account has no local
  password, so you cannot lock yourself out).

## Tests and checks

```sh
cargo test     # store + HTTP integration tests (tower oneshot, no network)
cargo clippy   # clean
cargo fmt      # formatted
```

A live smoke pass: serve against a temp database, create a user, and walk
verify → login → verify; recorded in the repo history message.

## OPNsense plugin

`plugin/` contains the wrapper, modeled on the `hongkongkiwi/opnsense-os-*`
house style (same layout as `opnsense-os-rustdesk-server`): MVC pages for
service control, base settings and user management; a configd template that
renders the base TOML plus the admin's extra config; an rc script running the
service as an unprivileged `authmonkey` user; and `scripts/build-pkg.sh`
producing a `pkg create` package for the signed `opnsense-packages` catalog.
See [plugin/README.md](plugin/README.md) and [deploy/README.md](deploy/README.md)
for the manual path.

Licensing: BSD-2-Clause, to match the upstream plugins repo rules.
