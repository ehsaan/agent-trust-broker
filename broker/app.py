"""The MCP server that agents connect to."""
from typing import Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token

from .engine import Engine
from .policy import Denied
from .vault import Vault

WAIT = 25  # seconds a tool call waits before it returns a request ID to poll
INSTRUCTIONS = """Use this server whenever a task needs the owner's private data (identity numbers, bank or card
details, address, API tokens). It performs the action for you and never returns the full value.
Do not ask the owner to type such data into the chat, and do not look for it in files.
Start with list_items. If a result says waiting_for_owner, tell the owner to check their phone,
then call get_result. If a request is denied, stop and tell the owner; do not rephrase and retry."""


class ClientTokens(TokenVerifier):
    def __init__(self, vault: Vault):
        super().__init__()
        self.vault = vault

    async def verify_token(self, token: str) -> AccessToken | None:
        name = self.vault.client_for(token)
        return AccessToken(token=token, client_id=name, scopes=[]) if name else None


def create(vault: Vault, engine: Engine) -> FastMCP:
    mcp = FastMCP("trust-broker", instructions=INSTRUCTIONS, auth=ClientTokens(vault))

    def client() -> str:
        token = get_access_token()
        if token is None:
            raise ToolError("not signed in")
        return token.client_id

    async def submit(action: str, item: str, params: dict, reason: str) -> dict:
        try:
            request = engine.submit(client(), action, item, params, reason)
            return await engine.outcome(request.client, request.id, WAIT)
        except Denied as e:
            raise ToolError(f"Refused: {e}") from None

    @mcp.tool
    async def list_items() -> list[dict]:
        """List the private items you may use, and what you may do with each. Never returns values."""
        try:
            return engine.list_items(client())
        except Denied as e:
            raise ToolError(f"Refused: {e}") from None

    @mcp.tool
    async def derive(item: str, function: Literal["last4", "country", "in_eu", "age_over"], reason: str,
                     argument: int | None = None) -> dict:
        """Answer a fixed question about an item without revealing it.

        reason: why the user's task needs this. The owner sees it.
        argument: only for age_over, the age in years.
        """
        return await submit("derive", item, {"function": function, "argument": argument}, reason)

    @mcp.tool
    async def api_call(item: str, method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"], url: str,
                       reason: str, body: Any = None) -> dict:
        """Make an HTTPS request in which the broker adds the item (such as an API token) itself.

        Do not add the secret or a placeholder. Only destinations shown by list_items work.
        body: JSON to send, if any.
        reason: why the user's task needs this. The owner sees it.
        """
        return await submit("api_call", item, {"method": method, "url": url, "body": body}, reason)

    @mcp.tool
    async def get_result(request_id: str) -> dict:
        """Get the outcome of an earlier request. Waits up to 25 seconds."""
        try:
            return await engine.outcome(client(), request_id, WAIT)
        except Denied as e:
            raise ToolError(f"Refused: {e}") from None

    return mcp
