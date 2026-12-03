"""LLM adapters. Remote calls are mocked. Demo never touches the network."""

from __future__ import annotations

import json

import httpx
import pytest

from crosslabel_graph_check.errors import ConfigError, LlmError
from crosslabel_graph_check.llm import (
    AnthropicLlm,
    DemoLlm,
    GeminiLlm,
    OpenAiLlm,
    grounded_user_text,
    llm_from_env,
)

SOURCE = "The pilot covers the parts catalog only. Budget already approved: $18,000."
INSTRUCTION = "Summarize the source for a busy operator."


def _body(request: httpx.Request) -> dict:
    return json.loads(request.content.decode())


def test_demo_is_deterministic_and_offline():
    llm = DemoLlm("fixed summary")
    assert llm.name == "demo"
    assert llm.complete(source_text=SOURCE, instruction=INSTRUCTION) == "fixed summary"
    assert llm.complete(source_text="other", instruction="other") == "fixed summary"


def test_grounding_text_contains_only_the_source_and_the_task():
    text = grounded_user_text(SOURCE, INSTRUCTION)
    assert SOURCE in text
    assert INSTRUCTION in text
    assert text.startswith("Source:")


def test_openai_sends_a_grounded_chat_request():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers["authorization"]
        seen["body"] = _body(request)
        seen["path"] = request.url.path
        return httpx.Response(200, json={"choices": [{"message": {"content": "Catalog only. $18,000."}}]})

    llm = OpenAiLlm(
        api_key="sk-test",
        model="gpt-4o-mini",
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )
    assert llm.complete(source_text=SOURCE, instruction=INSTRUCTION) == "Catalog only. $18,000."
    assert seen["auth"] == "Bearer sk-test"
    assert seen["path"].endswith("/chat/completions")
    assert "only facts that appear in the source" in seen["body"]["messages"][0]["content"].lower()
    assert SOURCE in seen["body"]["messages"][1]["content"]
    assert seen["body"]["model"] == "gpt-4o-mini"
    assert seen["body"]["temperature"] == 0


def test_azure_openai_uses_the_deployment_url_and_api_key():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["api_key"] = request.headers["api-key"]
        seen["body"] = _body(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "Catalog only."}}]})

    llm = OpenAiLlm(
        api_key="azure-key",
        model="ignored",
        azure_endpoint="https://northwind.openai.azure.com",
        azure_deployment="summary-eastus",
        azure_api_version="2024-10-21",
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )
    assert llm.complete(source_text=SOURCE, instruction=INSTRUCTION) == "Catalog only."
    assert "northwind.openai.azure.com/openai/deployments/summary-eastus/chat/completions" in seen["url"]
    assert "api-version=2024-10-21" in seen["url"]
    assert seen["api_key"] == "azure-key"
    assert "model" not in seen["body"]
    assert SOURCE in seen["body"]["messages"][1]["content"]


def test_anthropic_and_gemini_ground_on_the_source():
    anthropic_seen = {}

    def anthropic(request: httpx.Request) -> httpx.Response:
        anthropic_seen["key"] = request.headers["x-api-key"]
        anthropic_seen["version"] = request.headers["anthropic-version"]
        anthropic_seen["body"] = _body(request)
        return httpx.Response(200, json={"content": [{"text": "From Anthropic."}]})

    gemini_seen = {}

    def gemini(request: httpx.Request) -> httpx.Response:
        gemini_seen["key"] = request.headers["x-goog-api-key"]
        gemini_seen["path"] = request.url.path
        gemini_seen["body"] = _body(request)
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "From Gemini."}]}}]},
        )

    claude = AnthropicLlm(
        api_key="anthropic-key",
        model="claude-sonnet-4-5",
        transport=httpx.MockTransport(anthropic),
        sleep=lambda _s: None,
    )
    flash = GeminiLlm(
        api_key="gemini-key",
        model="gemini-3.5-flash-lite",
        transport=httpx.MockTransport(gemini),
        sleep=lambda _s: None,
    )
    assert claude.complete(source_text=SOURCE, instruction=INSTRUCTION) == "From Anthropic."
    assert flash.complete(source_text=SOURCE, instruction=INSTRUCTION) == "From Gemini."
    assert anthropic_seen["key"] == "anthropic-key"
    assert anthropic_seen["version"] == "2023-06-01"
    assert "only facts" in anthropic_seen["body"]["system"].lower()
    assert SOURCE in anthropic_seen["body"]["messages"][0]["content"]
    assert gemini_seen["key"] == "gemini-key"
    assert gemini_seen["path"].endswith("/models/gemini-3.5-flash-lite:generateContent")
    assert "only facts" in gemini_seen["body"]["systemInstruction"]["parts"][0]["text"].lower()
    assert SOURCE in gemini_seen["body"]["contents"][0]["parts"][0]["text"]


def test_llm_errors_and_missing_keys():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="invalid key")

    llm = OpenAiLlm(api_key="sk-test", model="gpt-4o-mini", transport=httpx.MockTransport(handler), max_retries=0)
    with pytest.raises(LlmError, match="401"):
        llm.complete(source_text=SOURCE, instruction=INSTRUCTION)
    with pytest.raises(ConfigError):
        OpenAiLlm(api_key="", model="gpt-4o-mini")
    with pytest.raises(ConfigError):
        llm_from_env("anthropic", {"ANTHROPIC_API_KEY": ""})
    with pytest.raises(ConfigError):
        llm_from_env("nope", {})


def test_llm_from_env_selects_azure_when_configured():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    llm = llm_from_env(
        "openai",
        {
            "AZURE_OPENAI_ENDPOINT": "https://northwind.openai.azure.com",
            "AZURE_OPENAI_DEPLOYMENT": "summary-eastus",
            "AZURE_OPENAI_API_KEY": "azure-key",
            "OPENAI_MODEL": "gpt-4o-mini",
        },
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )
    assert llm.complete(source_text=SOURCE, instruction=INSTRUCTION) == "ok"
    assert "summary-eastus" in seen["url"]


def test_gemini_default_model_is_current_flash():
    llm = llm_from_env("gemini", {"GEMINI_API_KEY": "gemini-key"})
    assert llm.model == "gemini-3.5-flash-lite"
