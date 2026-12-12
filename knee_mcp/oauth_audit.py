"""Bounded OAuth diagnostics; never log headers, tokens, query strings or passwords."""
import json
import logging
from urllib.parse import urlsplit

log = logging.getLogger("knee.oauth_audit")
PATHS = {"/mcp", "/register", "/authorize", "/login", "/token", "/revoke",
         "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"}
ERRORS = {"invalid_request", "invalid_client", "invalid_client_metadata", "invalid_redirect_uri",
          "invalid_grant", "invalid_scope", "access_denied", "unsupported_grant_type"}

class OAuthAudit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") not in PATHS:
            return await self.app(scope, receive, send)
        record = {"method": scope["method"], "path": scope["path"]}
        ua = dict(scope.get("headers", [])).get(b"user-agent", b"").lower()
        record["client_hint"] = next((x for x in ("grok", "xai", "claude", "openai", "chatgpt", "curl", "python", "mozilla") if x.encode() in ua), "other")
        request_body = bytearray()
        response_body = bytearray()
        status = 500

        async def read():
            event = await receive()
            if record["path"] == "/register" and event["type"] == "http.request":
                request_body.extend(event.get("body", b"")[:max(0, 16385-len(request_body))])
            return event

        async def write(event):
            nonlocal status
            if event["type"] == "http.response.start":
                status = event["status"]
            elif event["type"] == "http.response.body" and status >= 400:
                response_body.extend(event.get("body", b"")[:max(0, 4096-len(response_body))])
            await send(event)

        try:
            await self.app(scope, read, write)
        finally:
            record["status"] = status
            if record["path"] == "/register" and len(request_body) <= 16384:
                try:
                    data = json.loads(request_body)
                    callbacks = []
                    for uri in data.get("redirect_uris", [])[:5]:
                        parsed = urlsplit(uri)
                        if parsed.scheme in ("https", "http") and parsed.hostname and not parsed.username and not parsed.password:
                            callbacks.append(parsed.scheme + "://" + parsed.netloc + parsed.path[:180])
                    record["callbacks_without_query"] = callbacks
                    method = data.get("token_endpoint_auth_method", "default")
                    record["token_auth_method"] = method if method in ("none", "client_secret_post", "client_secret_basic", "default") else "other"
                except (ValueError, TypeError, AttributeError):
                    record["registration_metadata"] = "unparseable"
            try:
                error = json.loads(response_body).get("error")
                if error in ERRORS:
                    record["error"] = error
            except (ValueError, TypeError, AttributeError):
                pass
            log.info("oauth_audit %s", json.dumps(record, ensure_ascii=True))
