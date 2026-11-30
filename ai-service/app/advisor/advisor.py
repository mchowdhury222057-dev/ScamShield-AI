"""Context-grounded incident-response advisor: deterministic playbooks, optionally phrased by an LLM."""

import logging

from app.advisor import llm
from app.advisor.playbooks import COMMON_ENGAGED, REPORTING_STEPS, Playbook, detect_intent, select_playbook
from app.redaction import redact
from app.schemas import AdvisorRequest, AdvisorResponse, ScanContext

logger = logging.getLogger(__name__)

VERDICT_TEXT = {
    "HIGH_RISK_SCAM": "high-risk scam",
    "SUSPICIOUS": "suspicious",
    "SAFE": "low risk",
}


def _actions_for(playbook: Playbook, intent: str) -> list[str]:
    if intent in COMMON_ENGAGED:
        return list(COMMON_ENGAGED[intent]) + list(playbook.immediate_actions[:1])
    if intent == "report":
        return list(REPORTING_STEPS)
    return list(playbook.immediate_actions)


def _flag_sentence(ctx: ScanContext, limit: int = 3) -> str:
    labels = [f.label.rstrip(".") for f in ctx.red_flags[:limit]]
    if not labels:
        return ""
    if len(labels) == 1:
        return f"The main warning sign is: {labels[0].lower()}."
    return "The main warning signs are: " + "; ".join(lbl.lower() for lbl in labels) + "."


def compose_playbook_reply(ctx: ScanContext, playbook: Playbook, intent: str, actions: list[str]) -> str:
    verdict = VERDICT_TEXT[ctx.verdict]
    opener = {
        "shared_otp": "Act quickly — a shared code can be used within minutes.",
        "paid_money": "Act quickly — the sooner your bank knows, the better the chance of stopping the payment.",
        "clicked_link": "Opening a link is not always harmful by itself; what matters is what you entered.",
        "installed_app": "Treat the device as compromised until the remote-access app is removed.",
        "shared_info": "Shared details can be misused for follow-up fraud, so take these precautions.",
        "report": "Reporting helps protect others and creates a record if you need to dispute anything.",
        "legit_check": f"Based on the analysis, this message is rated {verdict} ({ctx.risk_score}/100).",
        "explain": f"This message scored {ctx.risk_score}/100 ({verdict}).",
    }.get(intent, f"This message was rated {verdict} ({ctx.risk_score}/100) — {playbook.title.lower()}.")

    parts = [opener]
    if intent in {"legit_check", "explain", "general"}:
        parts.append(playbook.summary)
        flags = _flag_sentence(ctx)
        if flags:
            parts.append(flags)
    steps = "\n".join(f"{i}. {a}" for i, a in enumerate(actions, start=1))
    parts.append(f"Recommended next steps:\n{steps}")
    return "\n\n".join(parts)


def _grounding(ctx: ScanContext, playbook: Playbook, intent: str, actions: list[str]) -> str:
    flags = "\n".join(f"- {f.label} ({f.id})" for f in ctx.red_flags[:8]) or "- none"
    steps = "\n".join(f"- {a}" for a in actions)
    return (
        "SCAN CONTEXT\n"
        f"Verdict: {ctx.verdict} | Risk score: {ctx.risk_score}/100 | Threat category: {ctx.threat_category}\n"
        f"Red flags:\n{flags}\n\n"
        f"PLAYBOOK: {playbook.title}\n{playbook.summary}\n"
        f"Detected user situation: {intent}\n"
        f"Recommended steps:\n{steps}\n"
        f"Reporting channels:\n" + "\n".join(f"- {s}" for s in REPORTING_STEPS)
    )


def _sanitize_history(req: AdvisorRequest) -> list[dict[str, str]]:
    """Redacts every message and drops leading assistant turns (the API requires a user turn first)."""
    msgs = [{"role": m.role, "content": redact(m.content).sanitized_text} for m in req.messages]
    while msgs and msgs[0]["role"] != "user":
        msgs.pop(0)
    return msgs


async def respond(req: AdvisorRequest) -> AdvisorResponse:
    last_user = next((m.content for m in reversed(req.messages) if m.role == "user"), "")
    intent = detect_intent(last_user)
    ctx = req.scan_context
    playbook = select_playbook(ctx.threat_category, ctx.verdict, intent)
    actions = _actions_for(playbook, intent)

    if llm.is_enabled():
        history = _sanitize_history(req)
        if history:
            try:
                reply = await llm.generate(_grounding(ctx, playbook, intent, actions), history)
                return AdvisorResponse(reply=reply, playbook_id=playbook.id, actions=actions, source="llm")
            except llm.LlmUnavailableError as exc:
                logger.warning("Advisor LLM unavailable, using playbook: %s", exc)

    reply = compose_playbook_reply(ctx, playbook, intent, actions)
    return AdvisorResponse(reply=reply, playbook_id=playbook.id, actions=actions, source="playbook")
