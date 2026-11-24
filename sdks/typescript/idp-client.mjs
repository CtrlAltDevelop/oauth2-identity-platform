// Minimal IdP client: PKCE, DPoP (RFC 9449) and token requests with automatic nonce retry.
// Zero dependencies; uses the platform WebCrypto (Node 20+, browsers, Deno, Bun).

const enc = new TextEncoder();
const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const jsonB64 = (value) => b64url(enc.encode(JSON.stringify(value)));
const sha256 = async (text) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));

export class TokenError extends Error {
  constructor(error, description = "") {
    super(description ? `${error}: ${description}` : error);
    this.error = error;
  }
}

/** A fresh code_verifier and its S256 challenge. Keep the verifier; send the challenge. */
export async function pkcePair() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  return { verifier, challenge: b64url(await sha256(verifier)) };
}

/** An ES256 key that signs DPoP proofs. The private key never leaves this object. */
export class DpopKey {
  static async generate() {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return new DpopKey(pair.privateKey, { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
  }

  constructor(privateKey, publicJwk) {
    this.privateKey = privateKey;
    this.publicJwk = publicJwk;
  }

  /** RFC 7638 thumbprint: what the server binds tokens to (`cnf.jkt`). */
  async thumbprint() {
    const { crv, kty, x, y } = this.publicJwk;
    return b64url(await sha256(JSON.stringify({ crv, kty, x, y })));
  }

  /** One proof per request: fresh jti, the method and URL it is for, `ath` when calling an API. */
  async proof(method, url, { nonce, accessToken } = {}) {
    const claims = {
      jti: b64url(crypto.getRandomValues(new Uint8Array(12))),
      htm: method.toUpperCase(),
      htu: url.split("#")[0].split("?")[0],
      iat: Math.floor(Date.now() / 1000),
    };
    if (nonce) claims.nonce = nonce;
    if (accessToken) claims.ath = b64url(await sha256(accessToken));
    const input = `${jsonB64({ typ: "dpop+jwt", alg: "ES256", jwk: this.publicJwk })}.${jsonB64(claims)}`;
    // WebCrypto already returns the raw r||s form a JWS wants
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.privateKey, enc.encode(input));
    return `${input}.${b64url(signature)}`;
  }
}

export class IdpClient {
  constructor({ issuer, clientId, clientSecret, dpop, fetch: fetchImpl = fetch }) {
    this.issuer = issuer.replace(/\/$/, "");
    Object.assign(this, { clientId, clientSecret, dpop, fetchImpl });
  }

  async #token(form) {
    const url = `${this.issuer}/token`;
    const body = new URLSearchParams(this.clientSecret ? form : { ...form, client_id: this.clientId });
    const base = { "Content-Type": "application/x-www-form-urlencoded" };
    if (this.clientSecret) base.Authorization = `Basic ${btoa(`${this.clientId}:${this.clientSecret}`)}`;
    const send = async (nonce) =>
      this.fetchImpl(url, {
        method: "POST",
        body,
        headers: this.dpop ? { ...base, DPoP: await this.dpop.proof("POST", url, { nonce }) } : base,
      });
    let response = await send();
    const nonce = response.headers.get("dpop-nonce");
    if (this.dpop && response.status === 400 && nonce) {
      if ((await response.clone().json()).error === "use_dpop_nonce") response = await send(nonce); // asked once
    }
    const data = await response.json();
    if (!response.ok) throw new TokenError(data.error ?? "server_error", data.error_description);
    return data;
  }

  clientCredentials(resource, scope) {
    return this.#token({ grant_type: "client_credentials", resource, ...(scope ? { scope } : {}) });
  }

  exchangeCode(code, redirectUri, verifier) {
    return this.#token({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier });
  }

  refresh(refreshToken, scope) {
    return this.#token({ grant_type: "refresh_token", refresh_token: refreshToken, ...(scope ? { scope } : {}) });
  }

  /** Headers for calling an API with this token (Bearer, or DPoP with a fresh proof). */
  async authorizationHeaders(token, method, url) {
    if (token.token_type === "DPoP" && this.dpop) {
      return {
        Authorization: `DPoP ${token.access_token}`,
        DPoP: await this.dpop.proof(method, url, { accessToken: token.access_token }),
      };
    }
    return { Authorization: `Bearer ${token.access_token}` };
  }
}
