# Deploying AuthMonkey on OPNsense

The service is a single static-ish binary; the OPNsense plugin (`plugin/`)
automates all of this, but a manual deploy is the fastest way to prove it on
the box.

## 1. Build for FreeBSD

On the box itself (or a FreeBSD 14+ amd64 VM):

```sh
pkg install rust
sh scripts/build-freebsd.sh
```

Then copy from the build output (scp lines it prints).

## 2. Install on the box

```sh
# as root on OPNsense
pw groupadd -n authmonkey 2>/dev/null || true
pw useradd -n authmonkey -g authmonkey -d /var/db/authmonkey -s /usr/sbin/nologin
mkdir -p -m 700 /var/db/authmonkey /usr/local/etc/authmonkey
cp /tmp/authmonkey.toml.example /usr/local/etc/authmonkey/authmonkey.toml
chmod 600 /usr/local/etc/authmonkey/authmonkey.toml
```

Secrets for OAuth sources go into `/etc/rc.conf.d/authmonkey_secrets` (0600):

```sh
AUTHMONKEY_GOOGLE_SECRET=...
AUTHMONKEY_GITHUB_SECRET=...
```

and are exported by appending to `/etc/rc.conf.d/authmonkey`:

```sh
authmonkey_enable=YES
```

(the daemon runs via `daemon(8)` under the rc script, so rc.conf.d vars are in
its environment.)

## 3. First user + start

```sh
printf '%s\n' 'a-long-password' | authmonkey user add andy --group admins --config /usr/local/etc/authmonkey/authmonkey.toml
service os_authmonkey start        # or: /usr/local/etc/rc.d/os_authmonkey start
curl -s http://127.0.0.1:7272/healthz   # -> ok
```

## 4. Gate an app through Caddy

The portal host (`public_url`, e.g. `auth.example.com`) and every app must be
DNS names under `cookie_domain`. Give Caddy a handler for the portal itself
(proxying to 127.0.0.1:7272) and a `forward_auth` block per app, as documented
by the os-caddy plugin:

```caddyfile
auth.example.com {
    handle {
        reverse_proxy 127.0.0.1:7272
    }
}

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

Create the redirect URI in each OAuth console as
`https://auth.example.com/login/oauth/<source-id>/callback`.

## 5. Smoke it

```sh
curl -s -D - -H 'x-forwarded-host: app1.example.com' -H 'x-forwarded-proto: https' \
     -H 'x-forwarded-method: GET' -H 'accept: text/html' \
     http://127.0.0.1:7272/api/verify | head -3   # 303 to the portal
```

then open `https://app1.example.com/` in a browser and sign in.

## Google / GitHub / OIDC notes

- Google console: authorized redirect URI
  `https://auth.example.com/login/oauth/google/callback`.
- GitHub OAuth app: callback
  `https://auth.example.com/login/oauth/github/callback`; enable
  `read:user` + `user:email` (default scopes).
- Any OIDC vendor (Entra ID, Okta, GitLab, Authentik, Pocket ID, ...) works
  with `type = "oidc"` plus its discovery URL — the same protocol Authentik
  uses for its generic OAuth source. SAML is not implemented (by design,
  milestone scope); SAML-only providers need an OIDC bridge (e.g. an
  Authentik instance as bridge).

## Uninstall

```sh
service os_authmonkey stop
rm -f /usr/local/bin/authmonkey /usr/local/etc/rc.d/os_authmonkey \
      /usr/local/etc/authmonkey/authmonkey.toml /var/run/os_authmonkey.pid
pw userdel authmonkey 2>/dev/null || true
rm -rf /var/db/authmonkey    # drops users, sessions and audit log
```
