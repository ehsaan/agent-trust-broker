#!/usr/bin/env python3
"""Sets up Pocket ID for the broker, over its private socket. Safe to run again.

Creates the only user, one API (the broker) and one client (Claude), and prints their IDs as JSON.
Reads the admin key from PROVISION_KEY; web-access.sh makes one that works only while this runs.
"""
import argparse, http.client, json, os, socket, sys

SCOPE = "trust-broker"
CLIENT = "claude-web"
CALLBACKS = ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]


class Unix(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=20)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class PocketID:
    def __init__(self, path: str, key: str):
        self.path, self.key = path, key

    def call(self, method: str, path: str, body=None, ok=(200, 201, 204)):
        c = Unix(self.path)
        try:
            c.request(method, path, json.dumps(body) if body is not None else None,
                      {"Content-Type": "application/json", "X-API-Key": self.key})
            r = c.getresponse()
            data = r.read()
        finally:
            c.close()
        if r.status not in ok:
            raise SystemExit(f"Pocket ID refused {method} {path} (HTTP {r.status}): {data[:300]!r}")
        return r.status, json.loads(data) if data else None


def provision(p: PocketID, resource: str, new_secret: bool = False) -> dict:
    # A new installation makes its first visitor the admin, so claim it before it is public.
    if p.call("GET", "/api/signup/setup", ok=range(200, 500))[0] == 204:
        p.call("POST", "/api/signup/setup", {"username": "owner", "firstName": "Owner"})
    users = p.call("GET", "/api/admin/users?pagination[limit]=100")[1]["data"]
    owner = next((u for u in users if u["username"] == "owner"), None)
    if owner is None or len(users) != 1:
        raise SystemExit("Pocket ID must have exactly one user, named 'owner'.")

    apis = p.call("GET", "/api/admin/apis?pagination[limit]=100")[1]["data"] or []
    api = next((a for a in apis if a["resource"] == resource), None) \
        or p.call("POST", "/api/admin/apis", {"name": "Trust broker", "resource": resource})[1]
    if [x["key"] for x in api["permissions"] or []] != [SCOPE]:
        api = p.call("PUT", f"/api/admin/apis/{api['id']}/permissions", {"permissions": [
            {"key": SCOPE, "name": "Ask the trust broker", "description": "Every request still needs your passkey."}]})[1]

    settings = {"id": CLIENT, "name": "Claude", "callbackURLs": CALLBACKS, "isPublic": False, "pkceEnabled": True,
                "requiresReauthentication": True, "deviceCodeEnabled": False,
                "accessTokenDurationMinutes": 10}   # the broker cannot see a token being revoked
    secret = None
    if p.call("GET", f"/api/admin/clients/{CLIENT}", ok=(200, 404))[0] == 404:
        made = p.call("POST", "/api/admin/clients", settings)[1]
        secret = (made.get("createdSecret") or {}).get("secret")
        new_secret = new_secret or secret is None
    else:
        p.call("PUT", f"/api/admin/clients/{CLIENT}", settings)
    if new_secret:
        old = p.call("GET", f"/api/admin/clients/{CLIENT}/secrets")[1] or []
        secret = p.call("POST", f"/api/admin/clients/{CLIENT}/secrets", {})[1]["secret"]
        for s in old:
            p.call("DELETE", f"/api/admin/clients/{CLIENT}/secrets/{s['id']}")
    p.call("PUT", f"/api/admin/apis/{api['id']}/clients/{CLIENT}", {
        "userDelegatedAccess": True, "userDelegatedPermissionIds": [x["id"] for x in api["permissions"]],
        "clientAccess": False, "clientPermissionIds": []})
    return {"client_id": CLIENT, "subject": owner["id"], "secret": secret}


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("socket")
    a.add_argument("resource")
    a.add_argument("--new-secret", action="store_true")
    a = a.parse_args()
    json.dump(provision(PocketID(a.socket, os.environ["PROVISION_KEY"]), a.resource, a.new_secret), sys.stdout)
