<div align="center">

# AuthMonkey Identity Provider (`authmonkey` / `os-authmonkey`)

**Self-hosted Rust identity provider with its own user database: forward-auth SSO, OAuth 2.1/OIDC server for MCP, self-service portal, and an OPNsense plugin.**

<p>
  <a href="https://github.com/hongkongkiwi-selfhosted/opnsense-os-authmonkey/actions/workflows/release.yml"><img src="https://github.com/hongkongkiwi-selfhosted/opnsense-os-authmonkey/actions/workflows/release.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/hongkongkiwi-selfhosted/opnsense-os-authmonkey/releases/latest"><img src="https://img.shields.io/github/v/release/hongkongkiwi-selfhosted/opnsense-os-authmonkey?label=release" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSD--2--Clause-blue.svg" alt="License: BSD-2-Clause" /></a>
  <img src="https://img.shields.io/badge/OPNsense-24%20%2F%2025%20%2F%2026-D94F00.svg" alt="OPNsense 24 / 25 / 26" />
  <img src="https://img.shields.io/badge/FreeBSD-14%20amd64-AB2B28.svg" alt="FreeBSD 14 amd64" />
</p>

<p>
  <a href="#why-this-shape">Why this shape</a> ·
  <a href="#quickstart-local">Quickstart</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#forward-auth-contract">Forward Auth</a> ·
  <a href="#oauthoidc-authorization-server-the-mcp-story">OAuth/OIDC</a> ·
  <a href="#opnsense-plugin">Plugin</a> ·
  <a href="#tests-and-checks">Tests</a>
</p>

</div>

---

A small self-hosted identity provider in Rust, with its own user database,
designed to sit in front of everything on an OPNsense box. Part of the
[`hongkongkiwi-selfhosted`](https://github.com/hongkongkiwi-selfhosted) OPNsense plugin
collection.

This repository ships the standalone `authmonkey` service — a **forward-auth
gate** (login portal, `/api/verify`, per-app group + MFA policies, external
Google/GitHub/OIDC login sources, magic-link sign-in, email OTP codes, and
e-mail password reset), an **OAuth 2.1 / OIDC authorization server**
(discovery, PKCE `/authorize`, `/token`, `/userinfo`, `/register`, RFC 7662
`/introspect`, RFC 7009 `/revoke`, RP-initiated `/logout`, EdDSA-signed JWT
access and ID tokens with a JWKS), and a `/account` **self-service portal**
(password, recovery codes, sessions, authorized apps, linked identities,
TOTP 2FA and WebAuthn passkeys) — along with the
[os-authmonkey plugin](#opnsense-plugin) in [`plugin/`](plugin/) that wraps
the service in OPNsense GUI pages. SAML is out of scope by design.

Current storage/operations additions: SQLite (default) or PostgreSQL
(`database_url`), admin REST API (`/api/admin/v1`, OpenAPI at
`/api/admin/v1/openapi.json`) with Bearer API tokens, multi-key JWT signing
rotation (`authmonkey key rotate`, JWKS graceful overlap), signed webhook
events with retry/delivery logs, invitations and required-action onboarding,
audited user impersonation, configurable password policy/password history/HIBP
checks, email verification, self-service profile edit/export/account deletion,
recovery-code regeneration, request IDs, Prometheus `/metrics`, `/livez`,
`/readyz`, optional JSON logs (`AUTHMONKEY_LOG_FORMAT=json`), and Docker /
Compose packaging (`Dockerfile`, `docker-compose.yml`, optional PostgreSQL
profile).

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
src/main.rs         CLI entry point (tracing init, dispatch)
src/lib.rs          library module exports and clock helper
src/cli.rs          serve, check, backup, user/key/token management
src/config.rs       TOML + AUTHMONKEY_* env config, validation
src/db.rs           portable schema migrations (SQLite + PostgreSQL)
src/backend.rs      SQLite/PostgreSQL connection abstraction
src/store.rs        users, groups, sessions, throttles, audit, API tokens, webhooks, invitations
src/api.rs          Admin REST API + OpenAPI document (Bearer API tokens)
src/password.rs     password policy, history check, HIBP k-anonymity lookup
src/webhooks.rs     signed webhook dispatcher with delivery logs
src/crypto.rs       Argon2id hashing, token generation, SHA-256 token digests
src/web.rs          axum router, forward-auth verify, login/logout, OAuth source callbacks
src/oauth.rs        external login providers (Google, GitHub, OIDC discovery)
src/issuer.rs       OAuth 2.1 / OIDC authorization server, JWKS rotation, RFC 7592 DCR management
src/selfservice.rs  /account self-service, invitations, required actions, impersonation stop
src/smtp.rs         SMTP mail delivery (plain, STARTTLS, TLS, dev_echo)
src/templates.rs    askama template view models
templates/          askama HTML pages + stylesheet
tests/              store and HTTP-level integration tests
deploy/             manual FreeBSD/OPNsense rc script, example TOML, deploy guide
scripts/            FreeBSD release binary build script (build-freebsd.sh)
plugin/             OPNsense os-authmonkey plugin wrapper and .pkg build script
```

## Quickstart (local)

```sh
cargo build
./target/debug/authmonkey check
printf '%s\n' 'a-long-password' | ./target/debug/authmonkey user add alice --group admins
./target/debug/authmonkey serve      # config from ./authmonkey.toml + env
```

Passwords are read from stdin (one line, 8–1024 characters) or via
`--password-file PATH`; the CLI refuses a TTY so nothing echoes.
`authmonkey user list --json` emits machine-readable rows for the plugin's
PHP layer, and `authmonkey backup <DEST.db>` writes a consistent online
snapshot via the SQLite backup API.

## Configuration

File (`--config PATH`, default `./authmonkey.toml`), overridden by
`AUTHMONKEY_*` environment variables:

| key                    | env                               | default                     | meaning |
|------------------------|-----------------------------------|-----------------------------|---------|
| `listen`               | `AUTHMONKEY_LISTEN`               | `127.0.0.1:7272`            | bind address; keep it loopback-only |
| `database`             | `AUTHMONKEY_DATABASE`             | `authmonkey.db`             | SQLite file (0600, parent dir 0700) |
| `public_url`           | `AUTHMONKEY_PUBLIC_URL`           | `http://127.0.0.1:7272`     | portal base URL, no path |
| `cookie_domain`        | `AUTHMONKEY_COOKIE_DOMAIN`        | unset                       | parent domain for the session cookie and redirect allow-list |
| `session_ttl_secs`     | `AUTHMONKEY_SESSION_TTL_SECS`     | `43200`                     | absolute session lifetime (min 300) |
| `session_idle_secs`    | `AUTHMONKEY_SESSION_IDLE_SECS`    | `7200`                      | idle session lifetime (`0` disables idle expiry) |
| `secure_cookies`       | `AUTHMONKEY_SECURE_COOKIES`       | `true` if `https://`, else `false` | sets `Secure` and uses the `__Secure-am_session` cookie name |
| `audit_retention_days` | `AUTHMONKEY_AUDIT_RETENTION_DAYS` | `90`                        | prune audit rows older than N days on login (`0` keeps forever) |
| `magic_links`          | `AUTHMONKEY_MAGIC_LINKS`          | `false`                     | enable magic-link e-mail login (requires `[smtp]` with `mode != "none"`) |
| `email_otp`            | `AUTHMONKEY_EMAIL_OTP`            | `false`                     | enable 6-digit e-mail code login (requires `[smtp]` with `mode != "none"`) |
| `password_reset`       | `AUTHMONKEY_PASSWORD_RESET`       | `false`                     | enable e-mail "forgot password" reset links (requires `[smtp]`) |
| `passkeys`             | `AUTHMONKEY_PASSKEYS`             | `false`                     | enable WebAuthn/passkey sign-in and enrollment (needs a DNS `cookie_domain`) |
| `require_mfa`          | `AUTHMONKEY_REQUIRE_MFA`          | `false`                     | require TOTP/passkey MFA for all gated hosts (per-policy override) |
| `dynamic_registration` | `AUTHMONKEY_DYNAMIC_REGISTRATION` | `true`                      | enable RFC 7591 dynamic client registration (`/register`) |

Structured sections (`[[sources]]`, `[[policies]]`, `[[clients]]`, `[smtp]`)
are configured in TOML; see
[`deploy/authmonkey.toml.example`](deploy/authmonkey.toml.example).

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

- `GET /api/verify` with a valid session (and matching `[[policies]]` group,
  if configured for that host) returns **2xx** plus `Remote-User`,
  `Remote-Groups` (comma-separated), `Remote-Name`, `Remote-Email`. Authenticated
  users denied by a host policy receive **403** JSON (`{"error":"forbidden"}`).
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
  exponential backoff (5 failures, 15 s doubling, 15 min cap) shared across
  username and e-mail identifiers, per-IP throttling, dummy hash verification
  for unknown users so timing does not reveal account existence, and client
  secret / DCR throttling. Argon2 overloads answer 503 without counting as
  failed attempts.
- Sessions expire on both an absolute TTL and an idle timeout; disabling an
  account, changing/resetting its password, or resetting MFA revokes sessions
  and OAuth tokens. Disabled users cannot exchange codes or refresh tokens.
- TOTP codes are single-use per time step, failed TOTP attempts have a
  persistent lockout, and enrollment issues eight single-use recovery codes.
- Forward-auth identity headers strip control characters from provider-supplied
  names and e-mails; MFA can be required globally or per policy.
- Pages: strict CSP (`default-src 'none'; script-src 'self'`, no inline JS),
  nosniff, DENY frames, no-referrer; `no-store` on everything authenticated.
- Audit table records login success/failure (with lockout and disabled-user
  detail), OAuth logins, passkey/TOTP/OTP/recovery/reset events, admin actions,
  and logout, with automatic retention pruning (`audit_retention_days`).
- Redirect targets (`rd`) are validated to the cookie domain or a subdomain
  of it; absolute URLs with userinfo or backslashes are rejected.

Remaining gaps: SAML (by design), OAuth JWT signing-key rotation, sender
constrained tokens (DPoP/mTLS), and TOTP secrets are stored in the SQLite
database without application-level encryption (protect the database file and
backups accordingly).

## External login providers (Google, GitHub, any OIDC)

Authentik-style "sources": each one is a button on the login page. Configure
them in `[[sources]]` (see
[`deploy/authmonkey.toml.example`](deploy/authmonkey.toml.example)); secrets
come from the environment via `client_secret_env`, never from the TOML file.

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
  The provider must report a verified e-mail (`email_verified`; GitHub uses
  `/user/emails` verified entries) before matching or provisioning by
  address — unverified claims are refused, so a provider cannot hijack a
  local account whose address it merely claims.
  The provider callback URL is
  `{public_url}/login/oauth/<source-id>/callback`.
- SAML is out of scope; SAML-only vendors need an OIDC-capable bridge.

## Per-app access policy

A `[[policies]]` entry binds a proxy host to the groups allowed through it:

```toml
[[policies]]
host = "admin.example.com"
groups = ["admins"]
require_mfa = true   # optional; defaults to the global require_mfa setting
```

Unlisted hosts only require a valid session (plus MFA if `require_mfa` is set).
Port suffixes on `X-Forwarded-Host` are ignored; the check runs inside
`verify`, so it holds for every request through Caddy. MFA-required denials
return 403 JSON `{"error":"mfa_required"}`.

## Identity model (better-auth parity)

| capability | status |
|---|---|
| username/password | yes (Argon2id, lockout, CSRF, Origin check) |
| email/password (e-mail as identifier) | yes |
| Google / GitHub / any OIDC IdP | yes (`[[sources]]`) |
| magic-link e-mail login | yes (`magic_links` + `[smtp]`, single-use, 15 min) |
| self-service portal | yes (`/account`: password, recovery codes, sessions, authorized apps, linked identities) |
| OAuth 2.1 / OIDC authorization server | yes (for MCP and any OAuth client) |
| dynamic client registration (RFC 7591) | yes (rate-limit per IP) |
| refresh-token rotation + reuse detection | yes (with scope narrowing) |
| TOTP 2FA (authenticator apps) | yes (enroll at /account/totp, replay-safe, 8 recovery codes) |
| passkeys/WebAuthn | yes (`passkeys = true` + a DNS `cookie_domain`) |
| email OTP codes | yes (`email_otp = true` + `[smtp]`) |
| password reset by e-mail | yes (`password_reset = true` + `[smtp]`) |
| enforced MFA | yes (`require_mfa` global or per policy) |
| session idle timeout | yes (`session_idle_secs`) |
| admin user management | yes (`/admin`: create/edit/delete, enable, password reset, MFA reset, unlock, revoke) |

## OAuth/OIDC authorization server (the MCP story)

AuthMonkey is the single identity provider for everything on the box,
including MCP servers hosted by the other plugins:

- `GET /.well-known/oauth-authorization-server` (and `/openid-configuration`)
  publishes authorization/token/userinfo/registration/introspection/
  revocation/logout endpoints and the JWKS URI,
  `code_challenge_methods_supported: ["S256"]` (MCP clients refuse
  servers without this), `id_token_signing_alg_values_supported: ["EdDSA"]`,
  and supported scopes.
- `GET/POST /authorize` shows the consent screen — "Authorize <app> on your
  account?" — and returns a code bound to the PKCE challenge (and any OIDC
  `nonce`). Consent is remembered per user+client until revoked.
- `POST /token` implements `authorization_code` (PKCE enforced), `refresh_token`
  (rotating with reuse detection and scope narrowing) and `client_credentials`
  for confidential clients. Access tokens are EdDSA-signed JWTs with an `aud`
  claim; when `openid` is requested the response also carries a signed
  `id_token` whose claims include `aud`, `nonce`, and (per scope) `email`/`name`.
- `GET /.well-known/jwks.json` publishes the Ed25519 public key for offline
  access/ID token verification.
- `GET/POST /userinfo` validates the Bearer access token and returns the
  OIDC claims allowed by the granted scopes.
- `POST /register` is RFC 7591 dynamic client registration (`gk-…` ids), which
  is how MCP clients self-register. Disable with `dynamic_registration = false`.
- `POST /introspect` (RFC 7662) lets resource servers — your MCP servers —
  validate bearer tokens with their client credentials. Set
  `allow_introspect = true` on those clients.
- `POST /revoke` (RFC 7009) revokes a token or its whole family, scoped to the
  client that owns it.
- `GET/POST /logout` signs out, accepts `post_logout_redirect_uri`/`rd`
  (validated to the cookie domain), and serves as the OIDC
  `end_session_endpoint`.

MCP server integration sketch (any language, from the MCP plugin):

```sh
curl -s -u mcp-files:$SECRET -d "token=$BEARER" https://auth.example.com/introspect
# -> {"active":true,"sub":"andy","scope":"mcp","client_id":"gk-…","exp":…}
```

Every access and refresh token is also stored as a SHA-256 digest in the
database, so `/introspect` and `/revoke` honour revocation immediately even
though clients can verify JWT signatures offline via JWKS; tokens also die
when the user is disabled.

## Self-service portal

`/account` (session required) shows profile, groups and:

- change your own password (current password verified; other sessions and
  authorized app tokens are revoked on success),
- list and sign out sessions (individually or everywhere),
- list authorized applications and revoke them (this deletes the consent and
  all tokens for that user+client),
- unlink external identities (refused if it would remove the last sign-in
  method: no local password, no other linked identity, no passkey),
- enroll TOTP two-factor at `/account/totp` (issues eight single-use recovery codes),
- enroll and remove passkeys at `/account/passkeys`.

## Sign-in methods

Password (with TOTP second factor or a recovery code when enrolled), passkeys
(WebAuthn, `passkeys = true` + `cookie_domain` set), email magic links
(`magic_links = true`), email one-time codes (`email_otp = true`), and
forgot-password e-mail reset links (`password_reset = true`) — all mail methods
need a working `smtp` relay (`mode = "none"` disables sending; `dev_echo = true`
writes the link/code into the audit log instead of emailing, which is what the
integration tests use).

## Database backup

`authmonkey backup` writes a consistent online snapshot (SQLite backup
API). The plugin registers it as configd action `authmonkey.backup`
(`configctl authmonkey backup` from the shell). To schedule it nightly:
**System → Settings → Cron → +**, pick command `authmonkey.backup`, set
`0 3 * * *`, enable. The rc script also snapshots the database on every
service start (before schema migrations run; disable with
`authmonkey_backup_on_start=NO` in `/etc/rc.conf.d/authmonkey`).

## Gating an app with HAProxy

`deploy/haproxy-authmonkey.conf` + `deploy/authmonkey_verify.lua` run a
forward-auth gate in front of any backend. One frontend serves both the
portal and the gated app, so no DNS name is needed:

```
install -m 644 deploy/authmonkey_verify.lua /usr/local/etc/haproxy-authmonkey.lua
install -m 644 deploy/haproxy-authmonkey.conf /usr/local/etc/haproxy-authmonkey.conf
haproxy -c -f /usr/local/etc/haproxy-authmonkey.conf && haproxy -f /usr/local/etc/haproxy-authmonkey.conf
```

- portal paths (`/login`, `/account`, `/admin`, `/token`, `/api/verify`, …)
  go to AuthMonkey on `127.0.0.1:7272`;
- every other path runs the Lua action, which calls `/api/verify` with the
  client cookie. `200` sets `x-remote-user` / `-name` / `-email` / `-groups`
  on the upstream request; otherwise browsers get a redirect to
  `/login?rd=<path>` and API clients get `401`.

HAProxy 3.x notes that cost time: the httpclient is `client:get{...}` (no
generic `send`), request headers must be arrays (`{value}`), and response
headers are unreliable — so identity is read from the JSON body that
`/api/verify` returns. Point `public_url`/`cookie_domain` at the frontend
address (`cookie_domain` may be an IP literal: it is used for `rd`
validation only, cookies stay host-only).

## Admin console

`/admin` (members of the `admins` group only) has an operator dashboard with
stats (users, enabled, MFA enrolled, active sessions, OAuth clients) and:

- **User directory**: search by username/display/e-mail/group, filter by
  status and MFA enrollment, status/MFA badges, group chips, quick
  enable/disable, and create-user form.
- **User detail page** (`/admin/users/<name>`): profile edit, toggle
  enable/disable, reset password, reset TOTP/recovery codes/passkeys, clear
  lockouts, revoke all sessions and app tokens, delete user, and manage:
  - group memberships,
  - TOTP status + remaining recovery codes,
  - passkeys (remove individually),
  - linked external identities (unlink),
  - active sessions,
  - authorized applications (revoke consent/tokens),
  - recent per-user audit events.
- **Audit log**: searchable/filterable latest 150 matching events.
- **OAuth clients**: revoke clients, toggle `allow_introspect` and
  `allow_client_credentials`.
- Destructive actions prompt for confirmation (same-origin `admin.js`,
  compatible with the strict CSP).

CLI equivalents: `authmonkey user add|passwd|enable|unlock|mfa-reset|sessions-revoke|rm|list [--json]`
and `authmonkey --version`. `authmonkey check` also warns about missing secret
environment variables.

## Tests and checks

```sh
cargo test     # store + HTTP integration tests (tower oneshot, no network)
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

A live smoke pass: serve against a temp database, create a user, and walk
verify → login → verify; recorded in the repo history message.

## OPNsense plugin

[`plugin/`](plugin/) contains the `os-authmonkey` wrapper, modeled on the
[`hongkongkiwi-selfhosted`](https://github.com/hongkongkiwi-selfhosted) `opnsense-os-*`
house style: MVC pages for service control, base settings, and user
management; a configd template that renders the base TOML plus the admin's
extra config; an rc script running the service as an unprivileged `authmonkey`
user; and [`plugin/scripts/build-pkg.sh`](plugin/scripts/build-pkg.sh)
producing a `pkg create` package.

### Distribution and current install status

The tagged [`v0.4.2` release](https://github.com/hongkongkiwi-selfhosted/opnsense-os-authmonkey/releases/tag/v0.4.2)
publishes `os-authmonkey-0.4.2.pkg`, and the plugin is listed in the unified
[`hongkongkiwi-selfhosted/opnsense-packages`](https://github.com/hongkongkiwi-selfhosted/opnsense-packages)
catalog manifest.

Install the release package directly on OPNsense:

```sh
pkg add -f os-authmonkey-0.4.2.pkg
```

Or bootstrap the catalog repository once the catalog has rebuilt with this release:

```sh
fetch -o /tmp/bootstrap.sh https://github.com/hongkongkiwi-selfhosted/opnsense-packages/releases/latest/download/bootstrap.sh && sh /tmp/bootstrap.sh
```

Then install `os-authmonkey` from **System → Firmware → Plugins** (or
`pkg install os-authmonkey`).

To build from source on FreeBSD/OPNsense:

- **Build the binary**: run [`scripts/build-freebsd.sh`](scripts/build-freebsd.sh)
  on FreeBSD 14+ / OPNsense with a current stable Rust toolchain (`rustup` recommended; edition 2024).
- **Build or stage the plugin package**: run
  `AUTHMONKEY_BIN=../target/release/authmonkey sh scripts/build-pkg.sh` inside
  `plugin/` — see [`plugin/README.md`](plugin/README.md).
- **Manual service deploy (without plugin)**: follow
  [`deploy/README.md`](deploy/README.md).

## TrueNAS / Docker / Cloudflare Native

- **Standalone Container**: `Dockerfile` + `docker-compose.yml` with optional profiles (`postgres`, `mysql`, `redis`). Also packaged as a TrueNAS SCALE app in [`truenas-packages`](https://github.com/hongkongkiwi-selfhosted/truenas-packages/tree/main/apps/authmonkey): container image `ghcr.io/hongkongkiwi-selfhosted/opnsense-os-authmonkey`.
- **Cloudflare Native (Workers + Containers + D1 + KV)**: [`wrangler.toml`](wrangler.toml) and [`cloudflare/worker.ts`](cloudflare/worker.ts) deploy AuthMonkey on Cloudflare Containers backed by Cloudflare D1 (`d1://<account_id>/<database_id>` or `[d1]`) and Cloudflare KV (`[cache]`).
- **Database Backends**: SQLite (default), PostgreSQL (`postgres://...`), MySQL / MariaDB (`mysql://...`), or Cloudflare D1 (`d1://...` / `[d1]`).
- **Distributed Cache / Rate-Limit Backends**: Optional Redis (`redis://...`) or Cloudflare KV (`[cache]`).
- **Perimeter Security (`[security]`)**: Global and per-policy country allowlist/denylist (`CF-IPCountry`, `X-Country-Code`, `X-Geo-Country`), IP/CIDR allowlist/denylist (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`), mTLS client certificate CN matching, and optional Cloudflare Turnstile verification on `/login`.
- **Cloudflare Access Parity**: `CF_Authorization` cookie + `CF-Access-Jwt-Assertion` / `CF-Access-Authenticated-User-Email` headers, `/cdn-cgi/access/{certs,logout,get-identity}`, M2M Service Tokens (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) with Admin UI (`/admin#service-tokens`) & REST API (`/api/admin/v1/service-tokens`), and `/apps` Application Launcher.
- **MCP OAuth 2.1 / OIDC Extras**: CORS headers + `OPTIONS` preflight on discovery/token/DCR/JWKS endpoints, RFC 9728 sub-path `/.well-known/oauth-protected-resource/{*path}`, RFC 9126 `/par`, RFC 9207 `iss`, RFC 8252 dynamic loopback redirect ports, OIDC `at_hash` + `auth_time`, pairwise `sub`, RP-Initiated Logout (`id_token_hint`), and OIDC Back-Channel Logout 1.0.
- See [`authmonkey.example.toml`](authmonkey.example.toml) for a complete reference config.

## Related OPNsense Plugins

Part of the [`hongkongkiwi-selfhosted`](https://github.com/hongkongkiwi-selfhosted) OPNsense plugin collection:

- **[`opnsense-packages`](https://github.com/hongkongkiwi-selfhosted/opnsense-packages)** — Unified signed FreeBSD/OPNsense `pkg` repository.
- **[`os-anisette-v3-server`](https://github.com/hongkongkiwi-selfhosted/opnsense-os-anisette-v3-server)** — Self-hosted Anisette v3 server for SideStore, LiveContainer and AltServer.
- **[`os-turn`](https://github.com/hongkongkiwi-selfhosted/opnsense-os-turn)** — Authenticated STUN/TURN server for WebRTC signalling.

## License

BSD-2-Clause — see [LICENSE](LICENSE).
