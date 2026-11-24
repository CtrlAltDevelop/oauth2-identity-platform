// Runs against a real IdP: ISSUER, CLIENT_ID and CLIENT_SECRET come from the environment.
import assert from "node:assert/strict";
import test from "node:test";
import { DpopKey, IdpClient, TokenError } from "../idp-client.mjs";

const { ISSUER, CLIENT_ID, CLIENT_SECRET } = process.env;
const payload = (jwt) => JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString());

test("DPoP token request against the real server: nonce retry, binding to our key", async () => {
  const dpop = await DpopKey.generate();
  const client = new IdpClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, dpop });
  const token = await client.clientCredentials("orders-api", "orders:read");
  assert.equal(token.token_type, "DPoP");
  assert.equal(payload(token.access_token).cnf.jkt, await dpop.thumbprint()); // the server computed the same RFC 7638 value
});

test("plain bearer token, and a bad secret is a TokenError", async () => {
  const plain = await new IdpClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }).clientCredentials("orders-api");
  assert.equal(plain.token_type, "Bearer");
  await assert.rejects(new IdpClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: "wrong" }).clientCredentials("orders-api"), (e) => e instanceof TokenError && e.error === "invalid_client");
});
