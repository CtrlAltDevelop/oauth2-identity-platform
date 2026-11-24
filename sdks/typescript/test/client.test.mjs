// Unit tests: run with `node --test` (Node 20+). No dependencies, fetch is mocked.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { DpopKey, IdpClient, pkcePair, TokenError } from "../idp-client.mjs";

const decode = (jwtPart) => JSON.parse(Buffer.from(jwtPart, "base64url").toString());
const parts = (jwt) => ({ header: decode(jwt.split(".")[0]), claims: decode(jwt.split(".")[1]) });

test("pkcePair: S256 of a long verifier, new every time", async () => {
  const { verifier, challenge } = await pkcePair();
  assert.equal(challenge, createHash("sha256").update(verifier).digest("base64url"));
  assert.ok(verifier.length >= 43 && verifier.length <= 128);
  assert.notEqual((await pkcePair()).verifier, verifier);
});

test("proof: binds method, url without query, nonce and the token hash; never the private key", async () => {
  const key = await DpopKey.generate();
  const { header, claims } = parts(await key.proof("get", "https://api.test/orders?page=2#x", { nonce: "n1", accessToken: "tok" }));
  assert.equal(header.typ, "dpop+jwt");
  assert.equal(header.alg, "ES256");
  assert.equal(header.jwk.d, undefined);
  assert.equal(claims.htm, "GET");
  assert.equal(claims.htu, "https://api.test/orders");
  assert.equal(claims.nonce, "n1");
  assert.equal(claims.ath, createHash("sha256").update("tok").digest("base64url"));
  assert.notEqual(parts(await key.proof("GET", "https://api.test/orders")).claims.jti, claims.jti);
});

test("proof signature verifies with the public key in its own header (raw r||s)", async () => {
  const key = await DpopKey.generate();
  const jwt = await key.proof("POST", "https://idp.test/token");
  const [h, c, s] = jwt.split(".");
  const publicKey = await crypto.subtle.importKey("jwk", parts(jwt).header.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, Buffer.from(s, "base64url"), new TextEncoder().encode(`${h}.${c}`));
  assert.equal(ok, true);
  assert.equal(Buffer.from(s, "base64url").length, 64);
});

test("thumbprint is RFC 7638: SHA-256 of the sorted members, stable per key", async () => {
  const key = await DpopKey.generate();
  const { crv, kty, x, y } = key.publicJwk;
  assert.equal(await key.thumbprint(), createHash("sha256").update(JSON.stringify({ crv, kty, x, y })).digest("base64url"));
  assert.equal(await key.thumbprint(), await key.thumbprint());
});

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

test("a nonce challenge is answered exactly once, with the server's nonce", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    const proof = parts(init.headers.DPoP).claims;
    seen.push(proof);
    return proof.nonce ? json(200, { access_token: "a", token_type: "DPoP" }) : json(400, { error: "use_dpop_nonce" }, { "DPoP-Nonce": "srv" });
  };
  const client = new IdpClient({ issuer: "https://idp.test/", clientId: "svc", clientSecret: "s", dpop: await DpopKey.generate(), fetch: fetchImpl });
  const token = await client.clientCredentials("orders-api", "orders:read");
  assert.equal(token.token_type, "DPoP");
  assert.equal(seen.length, 2);
  assert.equal(seen[1].nonce, "srv");
});

test("errors become TokenError; public clients send client_id and no Authorization", async () => {
  let captured;
  const fetchImpl = async (url, init) => { captured = init; return json(400, { error: "invalid_grant", error_description: "nope" }); };
  const client = new IdpClient({ issuer: "https://idp.test", clientId: "web", fetch: fetchImpl });
  await assert.rejects(client.refresh("rt"), (e) => e instanceof TokenError && e.error === "invalid_grant");
  assert.match(String(captured.body), /client_id=web/);
  assert.equal(captured.headers.Authorization, undefined);
});

test("confidential clients authenticate with Basic and do not put the secret in the body", async () => {
  let captured;
  const fetchImpl = async (url, init) => { captured = init; return json(200, { access_token: "a", token_type: "Bearer" }); };
  await new IdpClient({ issuer: "https://idp.test", clientId: "svc", clientSecret: "s3", fetch: fetchImpl }).clientCredentials("orders-api");
  assert.equal(captured.headers.Authorization, `Basic ${btoa("svc:s3")}`);
  assert.doesNotMatch(String(captured.body), /s3/);
});

test("authorizationHeaders: DPoP with a fresh proof for bound tokens, Bearer otherwise", async () => {
  const client = new IdpClient({ issuer: "https://idp.test", clientId: "svc", dpop: await DpopKey.generate() });
  const bound = await client.authorizationHeaders({ access_token: "t", token_type: "DPoP" }, "GET", "https://api.test/x");
  assert.equal(bound.Authorization, "DPoP t");
  assert.equal(parts(bound.DPoP).claims.ath, createHash("sha256").update("t").digest("base64url"));
  assert.deepEqual(await client.authorizationHeaders({ access_token: "t", token_type: "Bearer" }, "GET", "https://api.test/x"), { Authorization: "Bearer t" });
});
