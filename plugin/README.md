# os-authmonkey

OPNsense plugin wrapping the [AuthMonkey](../README.md) identity provider
(Rust forward-auth SSO service with its own user database, Google/GitHub/OIDC
login, per-app policies). Layout and packaging follow the
`opnsense-os-*` house conventions (`Mk/plugins.mk`, `pkg create` via
`scripts/build-pkg.sh`, catalog entry in `opnsense-packages`).

## Build

```sh
# 1. the service binary (on FreeBSD, the box or a VM)
sh ../scripts/build-freebsd.sh

# 2. the plugin package (stages on macOS, creates .pkg on FreeBSD)
AUTHMONKEY_BIN=../target/release/authmonkey sh scripts/build-pkg.sh
# -> dist/os-authmonkey-<version>.pkg
```

To place the plugin inside an OPNsense plugins repo checkout, copy this
directory to `www/authmonkey` (the root Makefile expects `../../Mk/plugins.mk`).

## Install on OPNsense

The `v0.4.2` release ships `os-authmonkey-0.4.2.pkg` on
[GitHub Releases](https://github.com/hongkongkiwi-selfhosted/opnsense-os-authmonkey/releases/latest):

```sh
pkg add -f os-authmonkey-0.4.2.pkg
```

It is also listed in the [`opnsense-packages`](https://github.com/hongkongkiwi-selfhosted/opnsense-packages)
manifest; after the catalog rebuild install with `pkg install os-authmonkey`.
See the main [README](../README.md#distribution-and-current-install-status) for
the full source-build and manual-deploy notes.

## What the GUI provides

- **Settings**: enable service, listen address, public URL, cookie domain,
  session TTL + idle timeout, secure cookies, global MFA requirement, and an
  "Extra config (TOML)" textarea that is appended verbatim to the generated
  config — that is where `[[sources]]` (Google/GitHub/OIDC login),
  `[[policies]]` (per-app group/MFA rules), `[[clients]]`, `[smtp]`,
  magic links, email OTP, password reset, and passkeys go.
- **Service**: start/stop/restart/status via configd.
- **Users**: list, add (with groups and display name), delete, password reset,
  enable/disable, unlock, reset MFA (TOTP/recovery codes/passkeys), and revoke
  sessions/app tokens. Passwords travel to configd through 0600 temp files,
  never argv or logs.

Client secrets for OAuth sources are read from the environment; put them in
`/etc/rc.conf.d/authmonkey_secrets` (0600) on the box (the rc script sources
and exports it before starting the service).

## Deploy over SSH

```sh
sh scripts/build-pkg.sh            # or scp src/ to the box directly
scp -r src/* root@192.168.30.1:/usr/local/
ssh root@192.168.30.1 '/usr/local/etc/rc.d/configd restart'
```

Then install the built `.pkg` through Firmware → Plugins once the catalog
repository is configured.
