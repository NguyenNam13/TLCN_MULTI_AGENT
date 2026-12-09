# -*- coding: utf-8 -*-
"""Transport HTTP chuẩn OpenAI/OpenRouter/OmniRouter kèm SSE streaming và tool calling."""

import json
import logging
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

import requests

logger = logging.getLogger("HybridLLMProvider")


def iter_clean_lines(response: requests.Response) -> Iterator[str]:
    """Đọc và chuẩn hóa từng dòng dữ liệu không rỗng từ HTTP streaming response."""
    try:
        for line in response.iter_lines(decode_unicode=True):
            if not line:
                continue
            if isinstance(line, bytes):
                line = line.decode("utf-8", errors="ignore")
            stripped = line.strip()
            if stripped:
                yield stripped
    finally:
        response.close()


def build_chat_messages(
    prompt: str,
    system_prompt: str,
    messages: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Chuẩn hóa danh sách messages OpenAI-compatible từ prompt và lịch sử hội thoại."""
    if not messages:
        built_default: List[Dict[str, Any]] = []
        if system_prompt:
            built_default.append({"role": "system", "content": system_prompt})
        built_default.append({"role": "user", "content": prompt or ""})
        return built_default

    built: List[Dict[str, Any]] = []
    has_sys = any(m.get("role") == "system" for m in messages if isinstance(m, dict))
    if not has_sys and system_prompt:
        built.append({"role": "system", "content": system_prompt})

    for msg in messages:
        if not isinstance(msg, dict) or not msg.get("role"):
            continue
        item: Dict[str, Any] = {
            "role": msg["role"],
            "content": "" if msg.get("content") is None else msg["content"],
        }
        for extra_key in ("tool_calls", "tool_call_id", "name"):
            if extra_key in msg and msg[extra_key] is not None:
                item[extra_key] = msg[extra_key]
        built.append(item)

    if prompt and not (
        built and built[-1].get("role") == "user" and built[-1].get("content") == prompt
    ):
        built.append({"role": "user", "content": prompt})
    return built


def normalize_tool_calls(raw_tool_calls: Any) -> List[Dict[str, Any]]:
    """Chuẩn hóa danh sách tool_calls từ phản hồi OpenRouter/OmniRouter hoặc Ollama."""
    if not isinstance(raw_tool_calls, list):
        return []
    normalized: List[Dict[str, Any]] = []
    for idx, tc in enumerate(raw_tool_calls):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = fn.get("name") or tc.get("name") or ""
        if not name:
            continue
        raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", "{}")
        if raw_args is None:
            norm_args: Any = "{}"
        elif isinstance(raw_args, (str, dict)):
            norm_args = raw_args
        else:
            norm_args = json.dumps(raw_args, ensure_ascii=False)
        call_id = tc.get("id") or f"call_{idx + 1}"
        normalized.append(
            {
                "id": str(call_id),
                "type": str(tc.get("type") or "function"),
                "function": {"name": str(name), "arguments": norm_args},
            }
        )
    return normalized


def extract_openai_usage(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Trích xuất thống kê token từ payload phản hồi chuẩn OpenAI."""
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return None
    p_tok = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
    c_tok = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
    t_tok = int(usage.get("total_tokens") or (p_tok + c_tok))
    if p_tok == 0 and c_tok == 0 and t_tok == 0:
        return None
    return {
        "prompt_tokens": p_tok,
        "completion_tokens": c_tok,
        "total_tokens": t_tok if t_tok > 0 else (p_tok + c_tok),
        "usage_estimated": False,
    }


def stream_sse_chunks(response: requests.Response) -> Iterator[str]:
    """Trích xuất nội dung delta content từ luồng Server-Sent Events (SSE)."""
    for line in iter_clean_lines(response):
        if line.startswith("data:"):
            raw_data = line[5:].strip()
            if raw_data == "[DONE]":
                break
            try:
                chunk_json = json.loads(raw_data)
                delta = chunk_json.get("choices", [{}])[0].get("delta", {})
                content = delta.get("content")
                if content:
                    yield content
            except json.JSONDecodeError:
                continue


def _default_post(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_payload: Dict[str, Any],
    timeout: float,
    stream: bool,
    provider_label: str,
    allow_status_codes: Tuple[int, ...] = (200,),
) -> requests.Response:
    """Thực thi HTTP POST trực tiếp khi không truyền bộ retry tùy chỉnh."""
    resp = requests.post(url, headers=headers, json=json_payload, timeout=timeout, stream=stream)
    if resp.status_code not in allow_status_codes:
        raise requests.RequestException(
            f"{provider_label} API returned error code {resp.status_code}: {resp.text}"
        )
    return resp


def _build_openai_headers(endpoint: str, api_key: str) -> Dict[str, str]:
    """Build standard Authorization headers, adding OpenRouter metadata only when applicable."""
    headers: Dict[str, str] = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    low_ep = (endpoint or "").lower()
    if any(tok in low_ep for tok in ("openrouter", "localhost", "127.0.0.1")):
        headers["HTTP-Referer"] = "https://tlcn-soc.local"
        headers["X-Title"] = "TLCN Tro Ly SOC"
    return headers


def call_openrouter(
    *,
    endpoint: str,
    api_key: str,
    model: str,
    prompt: str,
    system_prompt: str,
    stream: bool = False,
    response_format: Optional[Dict[str, Any]] = None,
    messages: Optional[List[Dict[str, Any]]] = None,
    temperature: float = 0.2,
    max_tokens: int = 1500,
    timeout: float = 15.0,
    provider_label: str = "OmniRouter",
    post_fn: Optional[Callable[..., requests.Response]] = None,
    usage_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Union[str, Iterator[str]]:
    """Gửi yêu cầu Chat Completions chuẩn OpenAI tới Gemini, OpenRouter, hoặc OmniRouter."""
    headers = _build_openai_headers(endpoint, api_key)
    payload: Dict[str, Any] = {
        "model": model,
        "messages": build_chat_messages(prompt, system_prompt, messages),
        "stream": stream,
        "temperature": float(temperature),
        "max_tokens": int(max_tokens),
    }
    if response_format is not None:
        payload["response_format"] = response_format

    poster = post_fn or _default_post
    response = poster(
        endpoint,
        headers=headers,
        json_payload=payload,
        timeout=float(timeout),
        stream=stream,
        provider_label=provider_label,
    )

    if not stream:
        data = response.json()
        parsed_usage = extract_openai_usage(data)
        if parsed_usage is not None and usage_callback is not None:
            usage_callback(parsed_usage)
        choices = data.get("choices", [])
        if not choices:
            raise ValueError(f"{provider_label} response missing 'choices'")
        first_choice = choices[0] if isinstance(choices[0], dict) else {}
        message = first_choice.get("message") if isinstance(first_choice.get("message"), dict) else {}
        content = str(message.get("content") or "").strip()
        if not content:
            raise ValueError(f"{provider_label} returned empty content for model {model}")
        return content

    return stream_sse_chunks(response)


def call_openrouter_chat_completion(
    *,
    endpoint: str,
    api_key: str,
    model: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    response_format: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
    max_tokens: int = 1500,
    timeout: float = 15.0,
    provider_label: str = "OmniRouter",
    post_fn: Optional[Callable[..., requests.Response]] = None,
) -> Tuple[str, List[Dict[str, Any]], Optional[str], Optional[Dict[str, Any]], Optional[str]]:
    """Gửi Chat Completion có tools tới Gemini, OpenRouter, hoặc OmniRouter; tự retry bỏ tools khi HTTP 400."""
    headers = _build_openai_headers(endpoint, api_key)
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "temperature": float(temperature),
        "max_tokens": int(max_tokens),
    }
    if response_format is not None:
        payload["response_format"] = response_format
    if tools:
        payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice

    poster = post_fn or _default_post
    tools_fb_reason: Optional[str] = None
    allow_codes = (200, 400) if tools else (200,)
    response = poster(
        endpoint,
        headers=headers,
        json_payload=payload,
        timeout=float(timeout),
        stream=False,
        provider_label=provider_label,
        allow_status_codes=allow_codes,
    )

    if response.status_code == 400 and tools:
        logger.warning(
            "%s returned HTTP 400 with tools payload; retrying once without tools...",
            provider_label,
        )
        retry_payload = dict(payload)
        retry_payload.pop("tools", None)
        retry_payload.pop("tool_choice", None)
        tools_fb_reason = "tools_unsupported"
        response = poster(
            endpoint,
            headers=headers,
            json_payload=retry_payload,
            timeout=float(timeout),
            stream=False,
            provider_label=provider_label,
            allow_status_codes=(200,),
        )

    data = response.json()
    parsed_usage = extract_openai_usage(data)
    choices = data.get("choices", [])
    if not choices:
        raise ValueError(f"{provider_label} response missing 'choices'")
    first_choice = choices[0] if isinstance(choices[0], dict) else {}
    msg = first_choice.get("message", {}) if isinstance(first_choice.get("message"), dict) else {}
    content = msg.get("content") or ""
    norm_tools = normalize_tool_calls(msg.get("tool_calls"))
    finish_reason = first_choice.get("finish_reason")
    if finish_reason is None and norm_tools:
        finish_reason = "tool_calls"
    return str(content), norm_tools, finish_reason, parsed_usage, tools_fb_reason
