"""Token requests against the IdP, with PAR, PKCE and DPoP (nonce retry) done for you."""

from typing import Any
from urllib.parse import urlencode

import httpx

from idp_client.dpop import DpopKey
from idp_client.pkce import pkce_pair

TIMEOUT = 10.0


class TokenError(Exception):
    """The IdP refused. `error` is the OAuth error code; nothing else is guessed at."""

    def __init__(self, error: str, description: str = "") -> None:
        super().__init__(f"{error}: {description}" if description else error)
        self.error = error


class IdpClient:
    def __init__(  # noqa: PLR0913 - the client's identity and options
        self,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        dpop: DpopKey | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self._client_id, self._secret, self._dpop = client_id, client_secret, dpop
        self._transport = transport

    def _http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport)

    def _auth(self) -> httpx.BasicAuth | Any:
        if self._secret:
            return httpx.BasicAuth(self._client_id, self._secret)
        return httpx.USE_CLIENT_DEFAULT

    async def authorization_request(
        self, redirect_uri: str, scope: str, resource: str, state: str, use_par: bool = False
    ) -> tuple[str, str]:
        """(url to send the browser to, code_verifier to keep). With PAR the parameters are
        pushed first and the URL carries only a one-time reference."""
        verifier, challenge = pkce_pair()
        params = {
            "response_type": "code", "client_id": self._client_id, "redirect_uri": redirect_uri,
            "scope": scope, "resource": resource, "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }  # fmt: skip
        if self._dpop:
            params["dpop_jkt"] = self._dpop.thumbprint  # bind the code to our key too
        if use_par:
            async with self._http() as http:
                pushed = await http.post(f"{self.issuer}/par", data=params, auth=self._auth())
            _raise_for_error(pushed)
            params = {"client_id": self._client_id, "request_uri": pushed.json()["request_uri"]}
        return f"{self.issuer}/authorize?{urlencode(params)}", verifier

    async def exchange_code(self, code: str, redirect_uri: str, verifier: str) -> dict[str, Any]:
        return await self._token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }  # fmt: skip
        )

    async def refresh(self, refresh_token: str, scope: str | None = None) -> dict[str, Any]:
        form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        return await self._token({**form, **({"scope": scope} if scope else {})})

    async def client_credentials(self, resource: str, scope: str | None = None) -> dict[str, Any]:
        form = {"grant_type": "client_credentials", "resource": resource}
        return await self._token({**form, **({"scope": scope} if scope else {})})

    async def _token(self, form: dict[str, str]) -> dict[str, Any]:
        url = f"{self.issuer}/token"
        data = {**form, **({} if self._secret else {"client_id": self._client_id})}
        async with self._http() as http:
            headers = {"DPoP": self._dpop.proof("POST", url)} if self._dpop else {}
            response = await http.post(url, data=data, auth=self._auth(), headers=headers)
            nonce = response.headers.get("dpop-nonce")
            asked = self._dpop and response.status_code == 400 and nonce  # noqa: PLR2004
            if asked and response.json().get("error") == "use_dpop_nonce":  # asked once, then ok
                headers = {"DPoP": self._dpop.proof("POST", url, nonce=nonce)}  # type: ignore[union-attr]
                response = await http.post(url, data=data, auth=self._auth(), headers=headers)
        _raise_for_error(response)
        return dict(response.json())

    def authorization_headers(self, token: dict[str, Any], method: str, url: str) -> dict[str, str]:
        """Headers for calling an API with this token (Bearer, or DPoP with a fresh proof)."""
        access = str(token["access_token"])
        if token.get("token_type") == "DPoP" and self._dpop:
            return {
                "Authorization": f"DPoP {access}",
                "DPoP": self._dpop.proof(method, url, access_token=access),
            }
        return {"Authorization": f"Bearer {access}"}


def _raise_for_error(response: httpx.Response) -> None:
    if response.status_code < 400:  # noqa: PLR2004
        return
    try:
        body = response.json()
    except ValueError:
        raise TokenError("server_error", f"HTTP {response.status_code}") from None
    raise TokenError(str(body.get("error", "server_error")), str(body.get("error_description", "")))
