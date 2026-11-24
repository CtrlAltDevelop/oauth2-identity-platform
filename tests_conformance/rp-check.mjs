// An independent, strict relying party (panva/openid-client) against our IdP.
// Protocol with the Python test: we print `AUTH_URL <url>` and read the callback URL from stdin.
import * as client from "openid-client";
import readline from "node:readline";

const { ISSUER, RP_ID, SVC_ID, SVC_SECRET } = process.env;
const REDIRECT = "http://localhost:9999/cb";
const results = {};
const lines = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const insecure = { execute: [client.allowInsecureRequests] }; // http on localhost only

async function step(name, fn) {
  try { results[name] = { ok: true, detail: await fn() }; }
  catch (error) {
    const body = error.error ? ` [${error.error}: ${error.error_description ?? ""}]` : "";
    results[name] = { ok: false, detail: `${error.name}: ${error.message}${body}`.slice(0, 400) };
  }
}

async function callbackFor(authUrl) {
  console.log(`AUTH_URL ${authUrl}`);
  return new URL((await lines.next()).value);
}

// 1. discovery is validated strictly by the library (issuer must match exactly)
let config;
await step("discovery", async () => {
  config = await client.discovery(new URL(ISSUER), RP_ID, undefined, client.None(), insecure);
  const m = config.serverMetadata();
  if (!m.jwks_uri || !m.token_endpoint || !m.authorization_endpoint || !m.userinfo_endpoint) throw new Error("missing endpoint");
  return Object.keys(m).length + " metadata fields";
});

// 2. authorization code + PKCE (S256) + nonce + state; id_token validated by the library
let tokens;
await step("code_flow_pkce_nonce_idtoken", async () => {
  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState(), nonce = client.randomNonce();
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT, scope: "openid profile email", state, nonce,
    code_challenge: await client.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
  });
  const callback = await callbackFor(url.href);
  tokens = await client.authorizationCodeGrant(config, callback, { pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce, idTokenExpected: true });
  const claims = tokens.claims();
  if (claims.nonce !== nonce || claims.aud !== RP_ID) throw new Error("claims");
  return `id_token ok, sub ${claims.sub.slice(0, 8)}…, acr ${claims.acr}`;
});

// 3. state is enforced by the library; a wrong state must be refused client-side
await step("state_mismatch_is_detected_by_the_rp", async () => {
  const verifier = client.randomPKCECodeVerifier();
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT, scope: "openid", state: "expected-state-value", nonce: client.randomNonce(),
    code_challenge: await client.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
  });
  const callback = await callbackFor(url.href);
  try {
    await client.authorizationCodeGrant(config, callback, { pkceCodeVerifier: verifier, expectedState: "a-different-state", idTokenExpected: true });
  } catch { return "refused"; }
  throw new Error("accepted a wrong state");
});

// 4. UserInfo: the library checks that sub matches the id_token's sub
await step("userinfo", async () => {
  const info = await client.fetchUserInfo(config, tokens.access_token, tokens.claims().sub);
  if (!info.email) throw new Error("no email claim");
  return `email ${info.email}`;
});

// 5. refresh rotation, then revocation, then the old token must not work
await step("refresh_rotation_and_revocation", async () => {
  const next = await client.refreshTokenGrant(config, tokens.refresh_token);
  if (!next.refresh_token || next.refresh_token === tokens.refresh_token) throw new Error("not rotated");
  await client.tokenRevocation(config, next.refresh_token);
  try { await client.refreshTokenGrant(config, next.refresh_token); } catch { return "rotated, revoked, then refused"; }
  throw new Error("revoked token still worked");
});

// 6. PAR: the library pushes the request and sends only request_uri to /authorize
await step("pushed_authorization_request", async () => {
  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState(), nonce = client.randomNonce();
  const url = await client.buildAuthorizationUrlWithPAR(config, {
    redirect_uri: REDIRECT, scope: "openid", state, nonce,
    code_challenge: await client.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
  });
  if (!url.searchParams.get("request_uri") || url.searchParams.get("code_challenge")) throw new Error("request not pushed");
  const callback = await callbackFor(url.href);
  const t = await client.authorizationCodeGrant(config, callback, { pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce, idTokenExpected: true });
  return `code exchanged via PAR, ${t.token_type}`;
});

// 7. DPoP (RFC 9449) from an independent implementation: nonce retry is the library's job
await step("dpop_client_credentials", async () => {
  // our token endpoint advertises client_secret_basic (not _post), and a strict RP must follow that
  const svc = await client.discovery(new URL(ISSUER), SVC_ID, undefined, client.ClientSecretBasic(SVC_SECRET), insecure);
  const dpop = client.getDPoPHandle(svc, await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]));
  const t = await client.clientCredentialsGrant(svc, { resource: "orders-api", scope: "orders:read" }, { DPoP: dpop });
  const payload = JSON.parse(Buffer.from(t.access_token.split(".")[1], "base64url").toString());
  // the library lower-cases token_type (RFC 6749 §5.1: it is case-insensitive)
  if (t.token_type.toLowerCase() !== "dpop" || !payload.cnf?.jkt) throw new Error(`token not DPoP-bound: ${t.token_type} ${JSON.stringify(payload.cnf)}`);
  return `bound to jkt ${payload.cnf.jkt.slice(0, 8)}…`;
});

console.log(`RESULTS ${JSON.stringify(results)}`);
process.exit(0);
