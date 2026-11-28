"""Microsoft Graph auth, reads, and write-back.

Authentication is MSAL. Tokens and secrets come from the caller, which loads
them from the environment. This module does not embed an application secret.

Reads cover a drive item (plain text, Markdown, or DOCX) and a mailbox
message. Writes cover a small drive file, a Teams channel message, and a
SharePoint list item. Simple upload is limited to files under about 4 MB,
which is enough for a summary.
"""

from __future__ import annotations

import io
import os
import time
import zipfile
from dataclasses import dataclass
from typing import Any, Callable, Mapping
from urllib.parse import quote
from xml.etree import ElementTree as ET

import httpx

from .errors import ConfigError, GraphAuthError, GraphHttpError
from .http_retry import request_with_retry
from .records import Source

DEFAULT_SCOPES = (
    "User.Read",
    "Files.ReadWrite",
    "Mail.Read",
    "ChannelMessage.Send",
    "Sites.ReadWrite.All",
)
GRAPH_DEFAULT_SCOPE = "https://graph.microsoft.com/.default"
_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
USER_AGENT = "crosslabel-graph-check/0.1.1"


@dataclass(frozen=True)
class GraphSettings:
    client_id: str
    tenant_id: str = "common"
    flow: str = "device_code"
    client_secret: str | None = None
    user_id: str | None = None
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    timeout_s: float = 30.0
    max_retries: int = 4
    base_url: str = "https://graph.microsoft.com/v1.0"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> GraphSettings:
        source = os.environ if env is None else env
        client_id = source.get("MSGRAPH_CLIENT_ID", "").strip()
        if not client_id:
            raise ConfigError("MSGRAPH_CLIENT_ID is required")
        flow = source.get("MSGRAPH_AUTH_FLOW", "device_code").strip().lower() or "device_code"
        if flow not in {"device_code", "client_credentials"}:
            raise ConfigError("MSGRAPH_AUTH_FLOW must be device_code or client_credentials")
        tenant = source.get("MSGRAPH_TENANT_ID", "common").strip() or "common"
        secret = source.get("MSGRAPH_CLIENT_SECRET", "").strip() or None
        if flow == "client_credentials":
            if not secret:
                raise ConfigError("MSGRAPH_CLIENT_SECRET is required for client_credentials")
            if tenant in {"common", "consumers", "organizations"}:
                raise ConfigError(
                    "client_credentials needs the work or school tenant id "
                    f"(MSGRAPH_TENANT_ID), not {tenant!r}"
                )
        raw_scopes = source.get("MSGRAPH_SCOPES", "")
        scopes = tuple(part for part in raw_scopes.replace(",", " ").split() if part) or DEFAULT_SCOPES
        user_id = source.get("MSGRAPH_USER_ID", "").strip() or None
        try:
            timeout_s = float(source.get("MSGRAPH_TIMEOUT_SECONDS", "30") or "30")
            max_retries = int(source.get("MSGRAPH_MAX_RETRIES", "4") or "4")
        except ValueError as exc:
            raise ConfigError("MSGRAPH_TIMEOUT_SECONDS and MSGRAPH_MAX_RETRIES must be numbers") from exc
        base_url = source.get("MSGRAPH_BASE_URL", "https://graph.microsoft.com/v1.0").strip()
        return cls(
            client_id=client_id,
            tenant_id=tenant,
            flow=flow,
            client_secret=secret,
            user_id=user_id,
            scopes=scopes,
            timeout_s=timeout_s,
            max_retries=max_retries,
            base_url=base_url.rstrip("/"),
        )

    @property
    def authority(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}"


def acquire_token(settings: GraphSettings, *, msal_module: Any = None, printer: Callable[[str], None] = print) -> str:
    """Device-code (delegated) or client-credentials (app-only) via MSAL."""
    if msal_module is None:
        import msal as msal_module

    if settings.flow == "client_credentials":
        app = msal_module.ConfidentialClientApplication(
            settings.client_id,
            authority=settings.authority,
            client_credential=settings.client_secret,
        )
        result = app.acquire_token_for_client(scopes=[GRAPH_DEFAULT_SCOPE])
    else:
        app = msal_module.PublicClientApplication(settings.client_id, authority=settings.authority)
        flow = app.initiate_device_flow(scopes=list(settings.scopes))
        if "user_code" not in flow:
            raise GraphAuthError(flow.get("error_description") or flow.get("error") or "device code flow failed")
        printer(flow.get("message") or f"Enter code {flow['user_code']}")
        result = app.acquire_token_by_device_flow(flow)
    if "access_token" not in result:
        raise GraphAuthError(result.get("error_description") or result.get("error") or "token request failed")
    return str(result["access_token"])


def user_root(user_id: str | None) -> str:
    return f"/users/{user_id}" if user_id else "/me"


def content_path(
    *,
    user_id: str | None = None,
    drive_id: str | None = None,
    site_id: str | None = None,
    item_id: str | None = None,
    path: str | None = None,
) -> str:
    """URL path for a drive item's raw bytes."""
    if site_id and item_id:
        return f"/sites/{site_id}/drive/items/{item_id}/content"
    if drive_id and item_id:
        return f"/drives/{drive_id}/items/{item_id}/content"
    root = user_root(user_id)
    if item_id:
        return f"{root}/drive/items/{item_id}/content"
    if path:
        encoded = quote(path.lstrip("/"), safe="/")
        return f"{root}/drive/root:/{encoded}:/content"
    raise ConfigError("a document needs --item-id or --path")


def metadata_path_for_content(content: str) -> str:
    if content.endswith("/content"):
        return content[: -len("/content")]
    return content


def decode_document(name: str, raw: bytes) -> str:
    """Plain text, Markdown, or DOCX. Other types are decoded as UTF-8."""
    if name.lower().endswith(".docx") or _looks_like_docx(raw):
        return extract_docx_text(raw)
    return raw.decode("utf-8", errors="replace").strip()


def _looks_like_docx(raw: bytes) -> bool:
    if not raw.startswith(b"PK"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            return "word/document.xml" in archive.namelist()
    except zipfile.BadZipFile:
        return False


def extract_docx_text(raw: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            xml_bytes = archive.read("word/document.xml")
    except (zipfile.BadZipFile, KeyError) as exc:
        raise GraphHttpError(f"could not read DOCX text: {exc}") from exc
    root = ET.fromstring(xml_bytes)
    paragraphs: list[str] = []
    for paragraph in root.iter(f"{_W_NS}p"):
        texts = [node.text or "" for node in paragraph.iter(f"{_W_NS}t")]
        paragraphs.append("".join(texts))
    return "\n".join(paragraphs).strip()


def html_to_text(html: str) -> str:
    import html as html_lib
    import re

    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</p>", "\n", text)
    text = re.sub(r"(?s)<[^>]+>", "", text)
    return html_lib.unescape(text).strip()


class GraphClient:
    def __init__(
        self,
        token: str,
        *,
        base_url: str = "https://graph.microsoft.com/v1.0",
        timeout: float = 30.0,
        max_retries: int = 4,
        backoff: float = 0.5,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._token = token
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff = backoff
        self._sleep = sleep or time.sleep
        self._transport = transport
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=timeout,
            transport=transport,
            headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT},
        )

    def spawn(self) -> GraphClient:
        """Separate connection pool for the side-check thread."""
        return GraphClient(
            self._token,
            base_url=self._base_url,
            timeout=self._timeout,
            max_retries=self._max_retries,
            backoff=self._backoff,
            transport=self._transport,
            sleep=self._sleep,
        )

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        response = request_with_retry(
            self._client,
            method,
            url,
            max_retries=self._max_retries,
            sleep=self._sleep,
            backoff=self._backoff,
            **kwargs,
        )
        if response.status_code >= 400:
            raise GraphHttpError(
                f"Graph {method} {url} failed: HTTP {response.status_code} {response.text[:300]}",
                response.status_code,
            )
        return response

    def get_json(self, url: str, **kwargs: Any) -> Any:
        return self.request("GET", url, headers={"Accept": "application/json"}, **kwargs).json()

    def fetch_document(
        self,
        *,
        user_id: str | None = None,
        drive_id: str | None = None,
        site_id: str | None = None,
        item_id: str | None = None,
        path: str | None = None,
    ) -> Source:
        content = content_path(
            user_id=user_id, drive_id=drive_id, site_id=site_id, item_id=item_id, path=path
        )
        meta_url = metadata_path_for_content(content)
        meta = self.get_json(meta_url)
        name = str(meta.get("name") or (path or "document.txt").rsplit("/", 1)[-1])
        resolved_id = str(meta.get("id") or item_id or path or name)
        raw = self.request("GET", content, headers={"Accept": "*/*"}).content
        lower = name.lower()
        if lower.endswith((".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg")):
            return Source(
                source_id=resolved_id,
                source_type="document",
                text="",
                title=name,
                content_type=_content_type_for(lower),
                blob=raw,
                metadata={"filename": name, "uninspected_binary": True},
            )
        text = decode_document(name, raw)
        if not text.strip():
            raise GraphHttpError(f"document {name!r} had no text")
        blob = raw if lower.endswith(".docx") or _looks_like_docx(raw) else b""
        return Source(
            source_id=resolved_id,
            source_type="document",
            text=text,
            title=name,
            content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document" if blob else "text/plain",
            blob=blob,
            metadata={"filename": name},
        )

    def fetch_email(self, *, message_id: str | None = None, user_id: str | None = None) -> Source:
        root = user_root(user_id)
        select = (
            "id,subject,from,sender,replyTo,importance,hasAttachments,"
            "body,internetMessageHeaders,receivedDateTime"
        )
        params = {
            "$select": select,
            "$expand": "attachments($select=name,contentType)",
        }
        if not message_id or message_id == "latest":
            payload = self.get_json(
                f"{root}/messages",
                params={"$top": "1", "$orderby": "receivedDateTime desc", **params},
            )
            values = payload.get("value") or []
            if not values:
                raise GraphHttpError("the mailbox returned no messages")
            message = values[0]
        else:
            message = self.get_json(f"{root}/messages/{message_id}", params=params)
        if message.get("hasAttachments") and not message.get("attachments"):
            extra = self.get_json(
                f"{root}/messages/{message.get('id')}/attachments",
                params={"$select": "name,contentType"},
            )
            message = dict(message)
            message["attachments"] = extra.get("value") or []
        return _source_from_message(message)

    def write_text_file(self, path: str, text: str, *, user_id: str | None = None) -> str:
        encoded = quote(path.lstrip("/"), safe="/")
        url = f"{user_root(user_id)}/drive/root:/{encoded}:/content"
        self.request(
            "PUT",
            url,
            headers={"Content-Type": "text/plain; charset=utf-8"},
            content=text.encode("utf-8"),
        )
        return f"onedrive:{path}"

    def post_channel_message(self, team_id: str, channel_id: str, text: str) -> str:
        url = f"/teams/{team_id}/channels/{channel_id}/messages"
        self.request(
            "POST",
            url,
            json={"body": {"contentType": "text", "content": text}},
        )
        return f"teams:{team_id}/{channel_id}"


def _mailbox(value: Mapping[str, Any] | None) -> dict[str, str]:
    email = ((value or {}).get("emailAddress") or {}) if isinstance(value, Mapping) else {}
    return {"name": str(email.get("name") or ""), "address": str(email.get("address") or "")}


def _source_from_message(message: Mapping[str, Any]) -> Source:
    body = message.get("body") or {}
    raw_body = str(body.get("content") or "")
    content_type = str(body.get("contentType") or "text").lower()
    content = html_to_text(raw_body) if content_type == "html" else raw_body
    sender_from = _mailbox(message.get("from") if isinstance(message.get("from"), Mapping) else None)
    address = sender_from["address"] or sender_from["name"] or ""
    subject = str(message.get("subject") or "")
    received = str(message.get("receivedDateTime") or "")
    text = f"From: {address}\nSubject: {subject}\nDate: {received}\n\n{content}".strip()
    if not content.strip():
        raise GraphHttpError("the message had no body")
    headers: dict[str, str] = {}
    for item in message.get("internetMessageHeaders") or []:
        if not isinstance(item, Mapping):
            continue
        key = str(item.get("name") or "").lower()
        value = str(item.get("value") or "")
        if not key:
            continue
        headers[key] = f"{headers[key]}; {value}" if key in headers else value
    attachments = []
    for item in message.get("attachments") or []:
        if not isinstance(item, Mapping):
            continue
        attachments.append({
            "name": str(item.get("name") or ""),
            "contentType": str(item.get("contentType") or ""),
        })
    reply_to = []
    for item in message.get("replyTo") or []:
        if isinstance(item, Mapping):
            reply_to.append(_mailbox(item))
    return Source(
        source_id=str(message.get("id") or subject or "message"),
        source_type="email",
        text=text,
        title=subject,
        raw_body=raw_body,
        content_type="text/html" if content_type == "html" else "text/plain",
        metadata={
            "from": sender_from,
            "sender": _mailbox(message.get("sender") if isinstance(message.get("sender"), Mapping) else None),
            "reply_to": reply_to,
            "importance": str(message.get("importance") or ""),
            "has_attachments": bool(message.get("hasAttachments")),
            "headers": headers,
            "attachments": attachments,
            "received": received,
        },
    )


def _content_type_for(filename: str) -> str:
    if filename.endswith(".pdf"):
        return "application/pdf"
    if filename.endswith(".svg"):
        return "image/svg+xml"
    return "application/octet-stream"
