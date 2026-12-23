import { Container, getContainer } from "@cloudflare/containers";

export interface Env {
  AUTHMONKEY: DurableObjectNamespace<AuthMonkeyContainer>;
  DB?: D1Database;
  AUTHMONKEY_KV?: KVNamespace;
  AUTHMONKEY_PUBLIC_URL?: string;
  AUTHMONKEY_COOKIE_DOMAIN?: string;
  AUTHMONKEY_DATABASE_URL?: string;
  AUTHMONKEY_LOG_FORMAT?: string;
  AUTHMONKEY_CACHE__KV_ACCOUNT_ID?: string;
  AUTHMONKEY_CACHE__KV_NAMESPACE_ID?: string;
  AUTHMONKEY_CACHE__REDIS_URL?: string;
  AUTHMONKEY_SECURITY__TURNSTILE__ENABLED?: string;
  AUTHMONKEY_SECURITY__TURNSTILE__SITE_KEY?: string;
  AUTHMONKEY_SECURITY__COUNTRY_ALLOWLIST?: string;
  AUTHMONKEY_SECURITY__COUNTRY_DENYLIST?: string;
  AUTHMONKEY_CONTAINER_SHARD?: string;
  CLOUDFLARE_API_TOKEN?: string;
  AUTHMONKEY_TURNSTILE_SECRET?: string;
}

export class AuthMonkeyContainer extends Container<Env> {
  defaultPort = 7272;
  sleepAfter = "15m";
  override envVars: Record<string, string> = {};

  constructor(ctx: DurableObjectState<Record<string, unknown>>, env: Env) {
    super(ctx, env);
    const forwardKeys: Array<keyof Env> = [
      "AUTHMONKEY_PUBLIC_URL",
      "AUTHMONKEY_COOKIE_DOMAIN",
      "AUTHMONKEY_DATABASE_URL",
      "AUTHMONKEY_LOG_FORMAT",
      "AUTHMONKEY_CACHE__KV_ACCOUNT_ID",
      "AUTHMONKEY_CACHE__KV_NAMESPACE_ID",
      "AUTHMONKEY_CACHE__REDIS_URL",
      "AUTHMONKEY_SECURITY__TURNSTILE__ENABLED",
      "AUTHMONKEY_SECURITY__TURNSTILE__SITE_KEY",
      "AUTHMONKEY_SECURITY__COUNTRY_ALLOWLIST",
      "AUTHMONKEY_SECURITY__COUNTRY_DENYLIST",
      "CLOUDFLARE_API_TOKEN",
      "AUTHMONKEY_TURNSTILE_SECRET",
    ];
    for (const key of forwardKeys) {
      const val = env[key];
      if (typeof val === "string" && val.length > 0) {
        this.envVars[key] = val;
      }
    }
    this.envVars["AUTHMONKEY_LISTEN"] = "0.0.0.0:7272";
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Route to a regional shard (when AUTHMONKEY_CONTAINER_SHARD=colo) or a singleton primary.
    // Regional sharding requires a shared DB (D1/Postgres/MySQL) + shared cache (KV/Redis).
    const cf = (request as Request & { cf?: { country?: string; colo?: string } }).cf;
    const shard =
      env.AUTHMONKEY_CONTAINER_SHARD === "colo" && cf?.colo
        ? `colo-${cf.colo}`
        : "primary";
    const container = getContainer(env.AUTHMONKEY, shard);
    const headers = new Headers(request.headers);
    if (cf?.country && !headers.has("CF-IPCountry")) {
      headers.set("CF-IPCountry", cf.country);
    }
    const forwarded = new Request(request, { headers });
    return container.fetch(forwarded);
  },
};
