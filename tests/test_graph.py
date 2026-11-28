"""Graph auth, reads, write-back, and retry behavior. HTTP is mocked."""

from __future__ import annotations

import io
import json
import zipfile

import httpx
import pytest

from crosslabel_graph_check.errors import ConfigError, GraphAuthError, GraphHttpError
from crosslabel_graph_check.graph import (
    GRAPH_DEFAULT_SCOPE,
    GraphClient,
    GraphSettings,
    acquire_token,
    content_path,
    decode_document,
    extract_docx_text,
    html_to_text,
)
from crosslabel_graph_check.http_retry import request_with_retry


def test_settings_from_env_device_code():
    settings = GraphSettings.from_env(
        {
            "MSGRAPH_CLIENT_ID": "app-id",
            "MSGRAPH_TENANT_ID": "common",
            "MSGRAPH_AUTH_FLOW": "device_code",
            "MSGRAPH_SCOPES": "User.Read, Files.ReadWrite",
        }
    )
    assert settings.flow == "device_code"
    assert settings.scopes == ("User.Read", "Files.ReadWrite")
    assert settings.client_secret is None
    assert settings.authority.endswith("/common")


def test_settings_reject_app_only_without_a_tenant():
    with pytest.raises(ConfigError, match="tenant id"):
        GraphSettings.from_env(
            {
                "MSGRAPH_CLIENT_ID": "app-id",
                "MSGRAPH_AUTH_FLOW": "client_credentials",
                "MSGRAPH_CLIENT_SECRET": "secret",
                "MSGRAPH_TENANT_ID": "common",
            }
        )
    with pytest.raises(ConfigError, match="CLIENT_SECRET"):
        GraphSettings.from_env(
            {
                "MSGRAPH_CLIENT_ID": "app-id",
                "MSGRAPH_AUTH_FLOW": "client_credentials",
                "MSGRAPH_TENANT_ID": "11111111-1111-1111-1111-111111111111",
            }
        )
    with pytest.raises(ConfigError, match="CLIENT_ID"):
        GraphSettings.from_env({})


def test_device_code_and_client_credentials(capsys):
    class Public:
        def __init__(self, client_id, authority=None):
            self.client_id = client_id
            self.authority = authority

        def initiate_device_flow(self, scopes):
            self.scopes = scopes
            return {"user_code": "ABCD", "message": "Enter code ABCD at the device page"}

        def acquire_token_by_device_flow(self, flow):
            assert flow["user_code"] == "ABCD"
            return {"access_token": "delegated"}

    class Confidential:
        def __init__(self, client_id, authority=None, client_credential=None):
            self.client_id = client_id
            self.authority = authority
            self.client_credential = client_credential

        def acquire_token_for_client(self, scopes):
            assert scopes == [GRAPH_DEFAULT_SCOPE]
            assert self.client_credential == "secret-value"
            return {"access_token": "app-only"}

    class Msal:
        PublicClientApplication = Public
        ConfidentialClientApplication = Confidential

    delegated = GraphSettings(client_id="app-id", tenant_id="consumers", scopes=("User.Read", "Mail.Read"))
    messages: list[str] = []
    assert acquire_token(delegated, msal_module=Msal, printer=messages.append) == "delegated"
    assert messages == ["Enter code ABCD at the device page"]

    app_only = GraphSettings(
        client_id="app-id",
        tenant_id="11111111-1111-1111-1111-111111111111",
        flow="client_credentials",
        client_secret="secret-value",
    )
    assert acquire_token(app_only, msal_module=Msal) == "app-only"
    captured = capsys.readouterr()
    assert "secret-value" not in captured.out
    assert "secret-value" not in captured.err


def test_auth_error_is_reported():
    class Public:
        def __init__(self, client_id, authority=None):
            pass

        def initiate_device_flow(self, scopes):
            return {"error": "invalid_client", "error_description": "app is not a public client"}

    class Msal:
        PublicClientApplication = Public

    settings = GraphSettings(client_id="app-id")
    with pytest.raises(GraphAuthError, match="public client"):
        acquire_token(settings, msal_module=Msal)


def test_content_paths():
    assert content_path(item_id="ITEM") == "/me/drive/items/ITEM/content"
    assert content_path(user_id="USER", path="Reports/Q3 brief.md") == (
        "/users/USER/drive/root:/Reports/Q3%20brief.md:/content"
    )
    assert content_path(site_id="SITE", item_id="ITEM") == "/sites/SITE/drive/items/ITEM/content"
    assert content_path(drive_id="DRIVE", item_id="ITEM") == "/drives/DRIVE/items/ITEM/content"
    with pytest.raises(ConfigError):
        content_path()


def _docx(paragraphs: list[str]) -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>" for text in paragraphs)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", xml)
    return buffer.getvalue()


def test_decode_markdown_and_docx():
    assert decode_document("brief.md", b"# Pilot\n\nForty technicians.\n") == "# Pilot\n\nForty technicians."
    text = extract_docx_text(_docx(["Hello depot", "Forty technicians"]))
    assert text == "Hello depot\nForty technicians"
    assert decode_document("brief.docx", _docx(["Parts catalog only"])) == "Parts catalog only"


def test_html_mail_body():
    html = "<p>Pilot starts <b>6 October</b>.</p><p>Questions come to me.</p><script>nope()</script>"
    text = html_to_text(html)
    assert "6 October" in text
    assert "Questions come to me." in text
    assert "nope" not in text


def test_fetch_document_and_email_and_write_back():
    routes: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        routes.append((request.method, request.url.path))
        path = request.url.path
        if path.endswith("/brief.md:"):
            return httpx.Response(200, json={"id": "item-9", "name": "brief.md"})
        if path.endswith("/content") and request.method == "GET":
            return httpx.Response(200, content=b"The pilot covers the parts catalog only.\n")
        if path.endswith("/messages") and request.method == "GET":
            assert request.url.params["$top"] == "1"
            assert "receivedDateTime desc" in request.url.params["$orderby"]
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "MSG1",
                            "subject": "Parts-lookup pilot next week",
                            "receivedDateTime": "2026-10-01T12:00:00Z",
                            "from": {"emailAddress": {"address": "luis.ortega@northwind.example"}},
                            "body": {
                                "contentType": "html",
                                "content": "<p>The pilot starts 6 October.</p>",
                            },
                        }
                    ]
                },
            )
        if path.endswith("/summary.txt:/content") and request.method == "PUT":
            assert request.content == b"Exactly this summary."
            return httpx.Response(200, json={"id": "written"})
        if path.endswith("/channels/CHANNEL/messages") and request.method == "POST":
            body = json.loads(request.content.decode())
            assert body == {"body": {"contentType": "text", "content": "Exactly this summary."}}
            return httpx.Response(201, json={"id": "chat"})
        if "/lists/LIST/items" in path and request.method == "POST":
            body = json.loads(request.content.decode())
            assert body["fields"]["CheckStatus"] == "ok"
            assert body["fields"]["Note"].startswith("Check these spans")
            return httpx.Response(201, json={"id": "row"})
        return httpx.Response(404, json={"error": {"message": path}})

    client = GraphClient("token", transport=httpx.MockTransport(handler), sleep=lambda _s: None)
    document = client.fetch_document(path="Reports/brief.md")
    assert document.source_type == "document"
    assert document.source_id == "item-9"
    assert "parts catalog" in document.text

    email = client.fetch_email(message_id="latest")
    assert email.source_id == "MSG1"
    assert email.source_type == "email"
    assert "luis.ortega@northwind.example" in email.text
    assert "6 October" in email.text
    assert "<p>" not in email.text

    assert client.write_text_file("out/summary.txt", "Exactly this summary.") == "onedrive:out/summary.txt"
    assert client.post_channel_message("TEAM", "CHANNEL", "Exactly this summary.") == "teams:TEAM/CHANNEL"

    from crosslabel_graph_check.records import SharePointListWriter, SideRecord

    record = SideRecord(
        original_llm_output="Exactly this summary.",
        flagged_spans="none",
        timestamp="2026-11-27T00:00:00Z",
        model_name="crosslabel:summary",
        source_id="item-9",
        source_type="document",
        check_status="ok",
        latency_ms=12,
    )
    SharePointListWriter(client, "SITE", "LIST").write(record)
    assert any(method == "POST" and path.endswith("/items") for method, path in routes)


def test_retries_honor_retry_after_and_backoff():
    sleeps: list[float] = []
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "1.5"}, json={"error": {"message": "slow down"}})
        if attempts["n"] == 2:
            return httpx.Response(503, json={"error": {"message": "unavailable"}})
        return httpx.Response(200, json={"id": "ok", "name": "brief.md"})

    client = GraphClient(
        "token",
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        max_retries=4,
        backoff=0.5,
    )
    payload = client.get_json("/me/drive/items/1")
    assert payload["id"] == "ok"
    assert sleeps == [1.5, 0.5]
    assert attempts["n"] == 3


def test_exhausted_retries_raise_and_client_errors_do_not_retry():
    attempts = {"n": 0}

    def always_503(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(503, text="still down")

    client = GraphClient("token", transport=httpx.MockTransport(always_503), sleep=lambda _s: None, max_retries=2)
    with pytest.raises(GraphHttpError) as caught:
        client.get_json("/me")
    assert caught.value.status_code == 503
    assert attempts["n"] == 3

    attempts["n"] = 0

    def bad_request(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(400, text="bad request")

    client = GraphClient("token", transport=httpx.MockTransport(bad_request), sleep=lambda _s: None, max_retries=4)
    with pytest.raises(GraphHttpError) as caught:
        client.get_json("/me")
    assert caught.value.status_code == 400
    assert attempts["n"] == 1


def test_transport_errors_retry():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise httpx.ConnectError("connection reset")
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    response = request_with_retry(client, "GET", "https://graph.microsoft.com/v1.0/me", max_retries=3, sleep=lambda _s: None)
    assert response.status_code == 200
    assert attempts["n"] == 3


def test_non_numeric_retry_after_falls_back():
    from crosslabel_graph_check.http_retry import retry_after_seconds

    response = httpx.Response(429, headers={"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"})
    assert retry_after_seconds(response, 0.5) == 0.5
    numeric = httpx.Response(503, headers={"Retry-After": "2"})
    assert retry_after_seconds(numeric, 0.5) == 2.0
