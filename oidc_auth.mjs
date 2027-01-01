// unified-auth oidc-lite client (spec: unified-auth slice 2).
//
// javascript (bun) port 2026-12-31 of oidc_auth.py; semantics and
// on-disk shapes unchanged so existing property sessions and pending
// cookies survive the flip (and a python rollback reads js-minted
// ones): authorization code + PKCE S256 redirect to the IdP at
// auth.casuconsulto.click, opaque server-side property session
// (24h, then silent re-authorize), scope guards, csrf. fail closed:
// unconfigured client secret or IdP unreachable = no new login;
// existing property sessions keep working until expiry
// (introspection is cached and a network failure never kills a live
// session, an active:false does).
//
// id_token ES256 verification via node crypto against the IdP jwks
// (the python copy did pure-python p-256 math for lack of a crypto
// lib; bun/node has one), plus userinfo for profile. secret +
// issuer override come from the environment at call time:
// AUTH_ISSUER (tests/stub) and the per-client secret var named in
// the client registry.
import { createHash, createHmac, randomBytes, timingSafeEqual,
         createPublicKey, verify as cryptoVerify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ISSUER = "https://auth.casuconsulto.click";
export const SESSION_S = 24 * 3600;
export const PENDING_S = 600;
export const INTROSPECT_CACHE_S = 300;
export const HTTP_TIMEOUT_S = 5;

export function _b64u(raw) {
  return Buffer.from(raw).toString("base64url");
}

export function _unb64u(s) {
  return Buffer.from(String(s), "base64url");
}

export function _sha(s) {
  return createHash("sha256").update(String(s)).digest("hex");
}

export function _rand(n = 32) {
  return _b64u(randomBytes(n));
}

export function _now() {
  return Math.floor(Date.now() / 1000);
}

function _compare_digest(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export function scope_allowed(granted, wanted) {
  // segment-wise scope match; '*:*' and per-segment '*' wildcards.
  const w = wanted.split(":");
  for (const g of granted || []) {
    if (g === "*:*") return true;
    const gp = g.split(":");
    if (gp.length === w.length &&
        gp.every((seg, i) => seg === "*" || seg === w[i])) return true;
  }
  return false;
}

export function parse_cookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const p = part.trim();
    const i = p.indexOf("=");
    const k = i < 0 ? p : p.slice(0, i);
    if (k) out[k] = i < 0 ? "" : p.slice(i + 1);
  }
  return out;
}

export class OIDCError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

export class OIDCClient {
  // one registered IdP client bound to one property surface.
  // env: mapping read at call time (default process.env; pond passes
  // its .env dict merged over process.env). session_file: json store
  // of hashed session ids, mode 600; session_file_var names an env
  // override. old_cookies: pre-cutover cookie names cleared on
  // callback/logout and never accepted.
  constructor({ client_id, secret_var, redirect_uri, scopes, cookie,
                session_file = null, session_file_var = null,
                old_cookies = [], env = null }) {
    this.client_id = client_id;
    this.secret_var = secret_var;
    this.redirect_uri = redirect_uri;
    this.scopes = [...scopes];
    this.cookie = cookie;
    this._session_file = session_file;
    this.session_file_var = session_file_var;
    this.old_cookies = [...old_cookies];
    this._env = env;
    this._jwks = null; // [issuer, keys, at]
  }

  get env() { return this._env === null ? process.env : this._env; }
  get issuer() {
    return (this.env.AUTH_ISSUER || ISSUER).replace(/\/+$/, "");
  }
  get secret() { return this.env[this.secret_var] || null; }
  get configured() { return Boolean(this.secret); }
  get session_file() {
    if (this.session_file_var && this.env[this.session_file_var]) {
      return this.env[this.session_file_var];
    }
    return this._session_file ||
      path.join("/tmp", `oidc-sessions-${this.client_id}.json`);
  }

  // ---- server-side property sessions (json file, hashed ids) ----
  _load_sessions() {
    try {
      const data = JSON.parse(fs.readFileSync(this.session_file, "utf8"));
      return (data && typeof data === "object" && !Array.isArray(data))
        ? data : {};
    } catch { return {}; }
  }

  _save_sessions(sessions) {
    const p = this.session_file;
    fs.mkdirSync(path.dirname(path.resolve(p)),
                 { recursive: true, mode: 0o700 });
    const tmp = `${p}.tmp-${process.pid}-${Math.random()
      .toString(36).slice(2)}`;
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, JSON.stringify(sessions));
    } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, p);
  }

  static _prune(sessions) {
    const t = _now();
    const out = {};
    for (const [k, v] of Object.entries(sessions)) {
      if (v && typeof v === "object" && (v.expires_at || 0) > t) {
        out[k] = v;
      }
    }
    return out;
  }

  session(cookie_header) {
    // live property session dict for the cookie, or null.
    // old pre-cutover cookies are never read.
    const token = parse_cookies(cookie_header)[this.cookie];
    if (!token) return null;
    const s = OIDCClient._prune(this._load_sessions())[_sha(token)];
    if (!s) return null;
    return { ...s, id_hash: _sha(token) };
  }

  async live_session(cookie_header) {
    // session() + cached introspection: definitive active:false
    // kills it, IdP trouble leaves it standing until expiry.
    const s = this.session(cookie_header);
    if (!s || !s.access_token || !this.configured) return s;
    if (_now() - (s.introspected_at || 0) < INTROSPECT_CACHE_S) return s;
    let data;
    try {
      data = await this._post_form("/introspect", {
        token: s.access_token, client_id: this.client_id,
        client_secret: this.secret });
    } catch { return s; }
    const sessions = OIDCClient._prune(this._load_sessions());
    if (!data.active) {
      delete sessions[s.id_hash];
      this._save_sessions(sessions);
      return null;
    }
    if (sessions[s.id_hash]) {
      sessions[s.id_hash].introspected_at = _now();
      this._save_sessions(sessions);
    }
    return s;
  }

  static require_scope(session, scope) {
    return Boolean(session) && scope_allowed(session.scopes, scope);
  }

  static csrf_ok(session, given) {
    const want = (session || {}).csrf || "";
    return Boolean(want && given) && _compare_digest(String(given), want);
  }

  // ---- idp http ----
  async _post_form(p, fields) {
    const r = await fetch(this.issuer + p, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString(),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_S * 1000),
    });
    if (!r.ok) {
      const e = new Error(`http ${r.status}`);
      e.code = r.status;
      e.http_error = true;
      throw e;
    }
    return r.json();
  }

  async _get_json(p, token = null) {
    const headers = token ? { authorization: `Bearer ${token}` } : {};
    const r = await fetch(this.issuer + p, {
      headers, signal: AbortSignal.timeout(HTTP_TIMEOUT_S * 1000) });
    if (!r.ok) {
      const e = new Error(`http ${r.status}`);
      e.code = r.status;
      e.http_error = true;
      throw e;
    }
    return r.json();
  }

  async _verify_id_token(id_token, nonce) {
    const parts = String(id_token || "").split(".");
    if (parts.length !== 3) throw new OIDCError("id_token malformed", 401);
    let header, claims, sig;
    try {
      header = JSON.parse(_unb64u(parts[0]).toString("utf8"));
      claims = JSON.parse(_unb64u(parts[1]).toString("utf8"));
      sig = _unb64u(parts[2]);
    } catch { throw new OIDCError("id_token malformed", 401); }
    if (header.alg !== "ES256") throw new OIDCError("id_token alg", 401);
    if (!this._jwks || this._jwks[0] !== this.issuer ||
        _now() - this._jwks[2] > 3600) {
      let keys;
      try { keys = (await this._get_json("/jwks.json")).keys || []; }
      catch { throw new OIDCError("jwks fetch failed", 503); }
      this._jwks = [this.issuer, keys, _now()];
    }
    let jwk = this._jwks[1].find((k) => k.kid === header.kid);
    if (!jwk) {
      // key rotation: one forced refresh, then refuse.
      let keys;
      try { keys = (await this._get_json("/jwks.json")).keys || []; }
      catch { throw new OIDCError("jwks fetch failed", 503); }
      this._jwks = [this.issuer, keys, _now()];
      jwk = keys.find((k) => k.kid === header.kid);
      if (!jwk) throw new OIDCError("id_token kid unknown", 401);
    }
    let ok = false;
    try {
      const key = createPublicKey({ key: jwk, format: "jwk" });
      ok = cryptoVerify("sha256",
                        Buffer.from(`${parts[0]}.${parts[1]}`),
                        { key, dsaEncoding: "ieee-p1363" }, sig);
    } catch { ok = false; }
    if (!ok) throw new OIDCError("id_token signature", 401);
    if (claims.iss !== this.issuer || claims.aud !== this.client_id ||
        (claims.exp || 0) < _now() ||
        (nonce && claims.nonce !== nonce) || !claims.sub) {
      throw new OIDCError("id_token claims", 401);
    }
    return claims;
  }

  // ---- login redirect + callback ----
  _sign_pending(payload) {
    const body = _b64u(Buffer.from(JSON.stringify(payload)));
    const mac = _b64u(createHmac("sha256", this.secret || "unconfigured")
      .update(body).digest());
    return `${body}.${mac}`;
  }

  _read_pending(value) {
    if (!value || !value.includes(".")) return null;
    const i = value.lastIndexOf(".");
    const body = value.slice(0, i);
    const mac = value.slice(i + 1);
    const want = _b64u(createHmac("sha256", this.secret || "unconfigured")
      .update(body).digest());
    if (!_compare_digest(mac, want)) return null;
    let payload;
    try { payload = JSON.parse(_unb64u(body).toString("utf8")); }
    catch { return null; }
    return (payload.exp || 0) > _now() ? payload : null;
  }

  static _safe_return(r, fallback = "/") {
    if (typeof r === "string" && r.startsWith("/") &&
        !r.startsWith("//") && !r.includes("\\")) return r;
    return fallback;
  }

  _cookie(name, value, max_age) {
    return `${name}=${value}; Path=/; HttpOnly; Secure; ` +
           `SameSite=Lax; Max-Age=${max_age}`;
  }

  _clear_old() {
    return this.old_cookies.map(
      (name) => ["set-cookie", this._cookie(name, "", 0)]);
  }

  begin_login(return_to = "/") {
    // [status, headers, body]: 303 to the IdP authorize, or
    // 503 fail-closed when the client secret is unconfigured.
    if (!this.configured) {
      return [503, [["content-type", "text/plain"]],
              "auth client unconfigured"];
    }
    const verifier = _rand(48);
    const challenge = _b64u(createHash("sha256").update(verifier).digest());
    const state = _rand(24);
    const nonce = _rand(24);
    const pending = this._sign_pending({
      state, nonce, verifier,
      return_to: OIDCClient._safe_return(return_to),
      exp: _now() + PENDING_S });
    const q = new URLSearchParams({
      client_id: this.client_id, response_type: "code",
      redirect_uri: this.redirect_uri,
      scope: ["openid", "profile", ...this.scopes].join(" "),
      state, nonce, code_challenge: challenge,
      code_challenge_method: "S256" });
    return [303, [
      ["location", `${this.issuer}/authorize?${q}`],
      ["set-cookie", this._cookie(`${this.cookie}_pending`, pending,
                                  PENDING_S)],
    ], ""];
  }

  async handle_callback(query, cookie_header) {
    // [status, headers, body, session|null]. query: parse_qs-shaped
    // (values arrays) or flat dict. mints the 24h property session.
    const q = (name) => {
      const v = query[name];
      return Array.isArray(v) && v.length ? v[0] : v;
    };
    const clear_pending = ["set-cookie",
      this._cookie(`${this.cookie}_pending`, "", 0)];
    const fail = (msg, status = 400) =>
      [status, [clear_pending, ["content-type", "text/plain"]],
       `login failed: ${msg}`, null];
    if (!this.configured) return fail("auth client unconfigured", 503);
    if (q("error")) return fail(String(q("error")), 401);
    const pending = this._read_pending(
      parse_cookies(cookie_header)[`${this.cookie}_pending`]);
    if (!pending || q("state") !== pending.state) {
      return fail("state mismatch");
    }
    if (!q("code")) return fail("no code");
    let tok;
    try {
      tok = await this._post_form("/token", {
        grant_type: "authorization_code", code: q("code"),
        client_id: this.client_id, client_secret: this.secret,
        redirect_uri: this.redirect_uri,
        code_verifier: pending.verifier });
    } catch (e) {
      return e.http_error ? fail("token exchange refused", 401)
                          : fail("identity provider unreachable", 503);
    }
    let claims;
    try {
      claims = await this._verify_id_token(tok.id_token, pending.nonce);
    } catch (e) {
      if (e instanceof OIDCError) return fail(e.message, e.status);
      throw e;
    }
    let profile = {};
    try {
      profile = await this._get_json("/userinfo", tok.access_token);
      if (profile.sub !== undefined && profile.sub !== null &&
          profile.sub !== claims.sub) {
        return fail("userinfo sub mismatch", 401);
      }
    } catch (e) {
      if (e instanceof OIDCError) throw e;
      profile = {}; // claims suffice
    }
    const token = _rand(32);
    const record = {
      principal_id: claims.sub,
      username: claims.preferred_username ||
        profile.preferred_username || null,
      display: claims.name || profile.name || null,
      scopes: (tok.scope || "").split(/\s+/).filter(Boolean),
      roles: profile.roles || [],
      access_token: tok.access_token || null,
      csrf: _rand(24),
      created_at: _now(), expires_at: _now() + SESSION_S,
      introspected_at: _now(),
    };
    const sessions = OIDCClient._prune(this._load_sessions());
    sessions[_sha(token)] = record;
    this._save_sessions(sessions);
    const headers = [["location", pending.return_to || "/"],
      ["set-cookie", this._cookie(this.cookie, token, SESSION_S)],
      clear_pending, ...this._clear_old()];
    return [303, headers, "", { ...record, id_hash: _sha(token) }];
  }

  end_session(cookie_header, redirect_to = "/") {
    // [status, headers, body]: drop the server-side session,
    // clear cookies, 303 to redirect_to (local path only).
    const token = parse_cookies(cookie_header)[this.cookie];
    if (token) {
      const sessions = OIDCClient._prune(this._load_sessions());
      delete sessions[_sha(token)];
      this._save_sessions(sessions);
    }
    return [303, [
      ["location", OIDCClient._safe_return(redirect_to)],
      ["set-cookie", this._cookie(this.cookie, "", 0)],
      ...this._clear_old()], ""];
  }
}
