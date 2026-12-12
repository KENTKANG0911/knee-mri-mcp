import json
import logging
import pytest
from knee_mcp.oauth_audit import OAuthAudit

@pytest.mark.anyio
async def test_registration_diagnostics_strip_secrets(caplog):
    payload = {"redirect_uris": ["https://grok.com/callback?code=secret-query"],
               "client_secret": "secret-body", "token_endpoint_auth_method": "none"}
    raw = json.dumps(payload).encode()
    sent = []
    async def app(scope, receive, send):
        assert (await receive())["body"] == raw
        await send({"type": "http.response.start", "status": 400, "headers": []})
        await send({"type": "http.response.body", "body": b'{"error":"invalid_redirect_uri","error_description":"secret-response"}'})
    async def receive():
        return {"type": "http.request", "body": raw}
    async def send(event):
        sent.append(event)
    with caplog.at_level(logging.INFO):
        await OAuthAudit(app)({"type":"http", "method":"POST", "path":"/register",
                              "query_string":b"token=secret-scope", "headers":[(b"authorization",b"secret-header"),(b"user-agent",b"grok secret-agent")]}, receive, send)
    assert '"error": "invalid_redirect_uri"' in caplog.text
    assert 'https://grok.com/callback' in caplog.text
    assert 'secret-' not in caplog.text
    assert sent[0]["status"] == 400

@pytest.mark.anyio
async def test_token_body_not_logged(caplog):
    async def app(scope, receive, send):
        await receive()
        await send({"type":"http.response.start", "status":200})
        await send({"type":"http.response.body", "body":b'{"access_token":"secret-response"}'})
    async def receive():
        return {"type":"http.request", "body":b"client_secret=secret-input"}
    async def send(event):
        pass
    with caplog.at_level(logging.INFO):
        await OAuthAudit(app)({"type":"http", "method":"POST", "path":"/token"}, receive, send)
    assert 'secret-' not in caplog.text
    assert '"status": 200' in caplog.text
