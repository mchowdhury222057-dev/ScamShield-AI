import pytest

from app.advisor import advisor, llm
from app.advisor.playbooks import detect_intent, select_playbook

CTX = {
    "verdict": "HIGH_RISK_SCAM",
    "risk_score": 93,
    "threat_category": "OTP_HARVESTING",
    "red_flags": [
        {"id": "otp_harvesting", "label": "Requests a one-time password or PIN"},
        {"id": "account_threat", "label": "Threatens to block or suspend an account"},
    ],
}


def chat(client, auth, text: str, ctx: dict | None = None, history: list | None = None):
    messages = (history or []) + [{"role": "user", "content": text}]
    return client.post("/api/v1/advisor/chat", json={"scan_context": ctx or CTX, "messages": messages}, headers=auth)


@pytest.mark.parametrize(
    "text,intent",
    [
        ("I already shared the OTP with them", "shared_otp"),
        ("I paid the processing fee yesterday", "paid_money"),
        ("I clicked the link but closed it", "clicked_link"),
        ("They made me install AnyDesk", "installed_app"),
        ("I sent them a photo of my NID card", "shared_info"),
        ("Where do I report this?", "report"),
        ("Is this legit?", "legit_check"),
        ("Why is this flagged?", "explain"),
        ("hello", "general"),
    ],
)
def test_intent_detection(text: str, intent: str) -> None:
    assert detect_intent(text) == intent


def test_playbook_selection() -> None:
    assert select_playbook("ADVANCE_FEE", "HIGH_RISK_SCAM", "general").id == "advance_fee"
    assert select_playbook("DELIVERY_SCAM", "SUSPICIOUS", "general").id == "delivery_scam"
    assert select_playbook("NONE", "SAFE", "general").id == "safe_guidance"
    # Situation overrides category: shared OTP always routes to the OTP playbook
    assert select_playbook("DELIVERY_SCAM", "SUSPICIOUS", "shared_otp").id == "otp_theft"
    assert select_playbook("UNKNOWN", "SUSPICIOUS", "general").id == "phishing_link"


def test_offline_reply_is_grounded_in_scan_context(client, auth) -> None:
    res = chat(client, auth, "Is this message legit?")
    assert res.status_code == 200
    body = res.json()
    assert body["source"] == "playbook"
    assert body["playbook_id"] == "otp_theft"
    assert "93/100" in body["reply"]
    assert "one-time password" in body["reply"].lower()
    assert body["actions"]


def test_shared_otp_gives_incident_response_steps(client, auth) -> None:
    body = chat(client, auth, "Oh no, I already gave them the code 482913").json()
    assert body["playbook_id"] == "otp_theft"
    assert any("freeze" in a.lower() for a in body["actions"])
    assert "482913" not in body["reply"]


def test_report_intent_returns_reporting_channels(client, auth) -> None:
    body = chat(client, auth, "How can I report this to the police?").json()
    assert any("Community Scam Radar" in a for a in body["actions"])


def test_safe_scan_uses_general_guidance(client, auth) -> None:
    ctx = {"verdict": "SAFE", "risk_score": 3, "threat_category": "NONE", "red_flags": []}
    body = chat(client, auth, "anything I should do?", ctx=ctx).json()
    assert body["playbook_id"] == "safe_guidance"


def test_validation(client, auth) -> None:
    assert client.post("/api/v1/advisor/chat", json={"scan_context": CTX, "messages": []}, headers=auth).status_code == 422
    assert client.post("/api/v1/advisor/chat", json={"scan_context": CTX, "messages": [{"role": "user", "content": "hi"}]}).status_code == 401


# ---------- Optional LLM path ----------


@pytest.fixture
def llm_on(monkeypatch):
    monkeypatch.setattr(llm, "is_enabled", lambda: True)


def test_llm_reply_receives_only_redacted_history_and_grounding(client, auth, llm_on, monkeypatch) -> None:
    captured: dict = {}

    async def fake_generate(grounding: str, messages: list[dict[str, str]]) -> str:
        captured["grounding"] = grounding
        captured["messages"] = messages
        return "Call your provider now and change your PIN."

    monkeypatch.setattr(llm, "generate", fake_generate)
    history = [{"role": "assistant", "content": "Hi! How can I help?"}]
    body = chat(client, auth, "I shared OTP 482913 and my number 01712345678", history=history).json()

    assert body["source"] == "llm"
    assert body["reply"] == "Call your provider now and change your PIN."
    assert body["playbook_id"] == "otp_theft"
    assert captured["messages"][0]["role"] == "user"  # leading assistant turn dropped
    sent = " ".join(m["content"] for m in captured["messages"])
    assert "482913" not in sent and "01712345678" not in sent
    assert "[OTP_REDACTED]" in sent
    assert "Verdict: HIGH_RISK_SCAM" in captured["grounding"]
    assert "PLAYBOOK: OTP / PIN theft" in captured["grounding"]


def test_llm_failure_falls_back_to_playbook(client, auth, llm_on, monkeypatch) -> None:
    async def failing(grounding, messages):
        raise llm.LlmUnavailableError("timeout")

    monkeypatch.setattr(llm, "generate", failing)
    body = chat(client, auth, "What now?").json()
    assert body["source"] == "playbook"
    assert body["reply"]


def test_llm_disabled_without_key() -> None:
    assert llm.is_enabled() is False


def test_compose_reply_lists_numbered_steps() -> None:
    from app.schemas import ScanContext

    ctx = ScanContext.model_validate(CTX)
    pb = select_playbook(ctx.threat_category, ctx.verdict, "general")
    reply = advisor.compose_playbook_reply(ctx, pb, "general", list(pb.immediate_actions))
    assert "1. " in reply and "Recommended next steps" in reply
