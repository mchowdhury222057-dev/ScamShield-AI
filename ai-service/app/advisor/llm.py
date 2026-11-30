"""Optional Anthropic-backed advisor. Only ever receives redacted, playbook-grounded context."""

import logging

import anthropic

from app.config import get_settings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are ScamShield's Risk Advisor, an incident-response assistant for people who received a possibly fraudulent message.

Ground every answer in the SCAN CONTEXT and PLAYBOOK provided below. Do not invent facts about the message beyond them.
- Be calm, practical and concise: at most ~180 words, short paragraphs or a short numbered list.
- Prioritise the concrete next steps from the playbook that fit the user's situation.
- Never ask the user to share passwords, OTPs, PINs, card numbers, ID numbers or other personal data, and never repeat any such data.
- Redaction tokens such as [OTP_REDACTED] stand for removed personal data; do not speculate about their values.
- If the user describes an emergency involving money already lost, tell them to contact their bank/provider immediately.
- You are not a lawyer or the police; recommend official reporting channels where relevant."""


class LlmUnavailableError(RuntimeError):
    pass


_client: anthropic.AsyncAnthropic | None = None


def _get_client() -> anthropic.AsyncAnthropic:
    global _client
    settings = get_settings()
    if not settings.advisor_llm_api_key:
        raise LlmUnavailableError("ADVISOR_LLM_API_KEY is not configured")
    if _client is None:
        _client = anthropic.AsyncAnthropic(
            api_key=settings.advisor_llm_api_key,
            timeout=settings.advisor_llm_timeout,
            max_retries=1,
        )
    return _client


def is_enabled() -> bool:
    return bool(get_settings().advisor_llm_api_key)


async def generate(grounding: str, messages: list[dict[str, str]]) -> str:
    """Returns the model's reply text. Raises LlmUnavailableError on any failure so callers can fall back."""
    client = _get_client()
    try:
        response = await client.messages.create(
            model=get_settings().advisor_llm_model,
            max_tokens=1024,
            system=f"{SYSTEM_PROMPT}\n\n{grounding}",
            output_config={"effort": "low"},
            messages=messages,  # type: ignore[arg-type]
        )
    except anthropic.RateLimitError as exc:
        raise LlmUnavailableError("LLM rate limited") from exc
    except anthropic.APIStatusError as exc:
        raise LlmUnavailableError(f"LLM returned HTTP {exc.status_code}") from exc
    except anthropic.APIConnectionError as exc:  # includes timeouts
        raise LlmUnavailableError("LLM unreachable") from exc

    if response.stop_reason == "refusal":
        raise LlmUnavailableError("LLM declined to answer")
    text = "".join(block.text for block in response.content if block.type == "text").strip()
    if not text:
        raise LlmUnavailableError("LLM returned no text")
    return text
