"""Web access: agents such as claude.ai, which reach the broker over the internet.

The login itself is done by Pocket ID, a separate program. The broker only checks its tokens.
Web access is on while root's file exists and the owner has not turned it off on the approval site.
"""
import json
from pathlib import Path

import httpx2
from fastmcp.server.auth import AccessToken, RemoteAuthProvider, TokenVerifier
from fastmcp.server.auth.providers.jwt import JWTVerifier

from .config import Config
from .policy import Policy
from .vault import Vault

SCOPE = "trust-broker"      # these two are also in web/provision.py
CLIENT = "claude-web"


class WebAccess:
    def __init__(self, on_file: Path, off_file: Path):
        self.on_file, self.off_file = on_file, off_file

    def subject(self) -> str | None:
        """The only login that is accepted, or None if web access is off."""
        try:
            if self.off_file.exists():
                return None
            return json.loads(self.on_file.read_text())["subject"] or None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    @property
    def on(self) -> bool:
        return self.subject() is not None

    def turn_off(self):
        """The broker can only turn it off. A systemd unit sees the file, and closes the rest as root."""
        self.off_file.touch(mode=0o600)


class Tokens(TokenVerifier):
    """Accepts the broker's own tokens, and Pocket ID's while web access is on."""

    def __init__(self, vault: Vault, policy, web: WebAccess | None = None, jwt: JWTVerifier | None = None):
        super().__init__()
        self.vault, self.policy, self.web, self.jwt = vault, policy, web, jwt

    async def verify_token(self, token: str) -> AccessToken | None:
        policy: Policy = self.policy()
        if token.startswith("tb_"):
            name = self.vault.client_for(token)
            if not name or (name in policy.clients and policy.clients[name].web):
                return None
            return AccessToken(token=token, client_id=name, scopes=[])
        subject = self.web.subject() if self.web and self.jwt else None
        if subject is None or policy.web_client is None:
            return None
        found = await self.jwt.verify_token(token)   # signature, issuer, audience, expiry and scope
        if found is None or found.claims.get("client_id") != CLIENT or found.claims.get("sub") != subject:
            return None
        return AccessToken(token=token, client_id=policy.web_client, scopes=[SCOPE], expires_at=found.expires_at)


def auth(config: Config, vault: Vault, policy, web: WebAccess):
    if not (config.mcp_domain and config.login_domain):
        return Tokens(vault, policy)
    base, issuer = f"https://{config.mcp_domain}", f"https://{config.login_domain}"
    # The keys come over Pocket ID's private socket, so no other program can offer false ones.
    http = httpx2.AsyncClient(transport=httpx2.AsyncHTTPTransport(uds=config.login_socket), timeout=10)
    jwt = JWTVerifier(jwks_uri="http://login/.well-known/jwks.json", issuer=issuer, audience=f"{base}/mcp",
                      algorithm="RS256", required_scopes=[SCOPE], http_client=http)
    return RemoteAuthProvider(Tokens(vault, policy, web, jwt), authorization_servers=[issuer], base_url=base,
                              scopes_supported=[SCOPE], challenge_scopes=[SCOPE], required_scopes=[],
                              resource_name="Trust broker")
