"""Offline incident-response playbooks used to ground every advisor answer."""

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Playbook:
    id: str
    title: str
    summary: str
    immediate_actions: tuple[str, ...]
    if_engaged: dict[str, tuple[str, ...]] = field(default_factory=dict)


REPORTING_STEPS = (
    "Report the message in ScamShield's Community Scam Radar so others are warned (personal data is redacted automatically).",
    "Forward scam SMS to your mobile operator's spam number (e.g. 7726 / SPAM) and block the sender.",
    "If money or an account was lost, file a report with your local police cyber-crime unit and keep screenshots as evidence.",
)

COMMON_ENGAGED: dict[str, tuple[str, ...]] = {
    "shared_otp": (
        "Call your bank / wallet provider on the number printed on your card or in the official app and ask them to freeze the account.",
        "Change your PIN and password from the official app, and sign out of all other devices.",
        "Check recent transactions and dispute any you do not recognise as soon as possible.",
    ),
    "paid_money": (
        "Contact your bank or payment provider immediately and ask for the transaction to be stopped or reversed.",
        "If you paid with gift cards, contact the card issuer right away with the card numbers and receipts.",
        "Do not pay any further 'release', 'recovery' or 'tax' fees — recovery scams target previous victims.",
    ),
    "clicked_link": (
        "Close the page and do not enter any information. If you already typed a password, change it now from the official site.",
        "Enable two-factor authentication on the affected account.",
        "Run a security scan on your device and update the browser and operating system.",
    ),
    "shared_info": (
        "Watch for follow-up scams that use your details to sound convincing.",
        "If you shared ID or card details, notify your bank and consider a fraud alert or card replacement.",
        "Change passwords on any account that used the same details or security answers.",
    ),
    "installed_app": (
        "Disconnect from the internet and uninstall the remote-access app (AnyDesk, TeamViewer, etc.).",
        "From a different, clean device, change your banking and email passwords.",
        "Ask your bank to monitor for unauthorised transfers.",
    ),
}

PLAYBOOKS: dict[str, Playbook] = {
    p.id: p
    for p in (
        Playbook(
            "otp_theft",
            "OTP / PIN theft",
            "The message tries to get you to reveal a one-time password or PIN. Anyone holding that code can log in or move money as you.",
            (
                "Do not share the code with anyone — not even someone claiming to be from your bank or wallet.",
                "Do not reply to the message or call back the number in it.",
                "If unsure, contact the provider through its official app or the number on your card.",
            ),
        ),
        Playbook(
            "impersonation",
            "Brand / authority impersonation",
            "The sender pretends to be a trusted organization or person to make an unusual request feel legitimate.",
            (
                "Contact the organization or person through a channel you already trust (official app, saved number).",
                "Do not use links, numbers or email addresses supplied in the message.",
                "Real organizations do not threaten immediate suspension over SMS or chat.",
            ),
        ),
        Playbook(
            "fake_mfs_receipt",
            "Fake mobile-money receipt (Cash In / Send Money)",
            "The SMS imitates a bKash/Nagad/Rocket receipt to make you believe money arrived. The scammer then calls "
            "claiming it was sent “by mistake” and pressures you to send it back — but no money ever arrived.",
            (
                "Open the official bKash / Nagad / Rocket app and check your real balance and transaction history.",
                "Do not send any money back or share your PIN/OTP, even if the caller is upset or threatening.",
                "Genuine receipts come from the provider's official sender, never a personal 01X number — block it.",
                "If unsure, call the official helpline: bKash 16247, Nagad 16167, Rocket 16216.",
            ),
        ),
        Playbook(
            "advance_fee",
            "Advance-fee / prize fraud",
            "You are promised money, a prize or a job — but only after paying a fee. The payment is the scam; the reward never arrives.",
            (
                "Do not pay any fee, tax or deposit to receive money.",
                "Stop replying — scammers will keep inventing new charges.",
                "Never send copies of your ID or bank details to claim a prize.",
            ),
        ),
        Playbook(
            "phishing_link",
            "Phishing link",
            "The link imitates a legitimate website to capture passwords, card numbers or one-time codes.",
            (
                "Do not open the link; navigate to the official site by typing its address yourself.",
                "Check the domain carefully — look-alike characters and extra words are common tricks.",
                "If you need to act on your account, use the provider's official app.",
            ),
        ),
        Playbook(
            "delivery_scam",
            "Fake delivery notice",
            "A fake parcel problem pushes you to a page that charges a small 'fee' or steals card details.",
            (
                "Track parcels only with your own tracking number on the courier's official site or app.",
                "Couriers do not ask for card details by SMS to release a parcel.",
                "Delete the message without clicking the link.",
            ),
        ),
        Playbook(
            "tech_support",
            "Tech-support scam",
            "Fake warnings or callers claim your device is infected so they can take remote control or charge for 'repairs'.",
            (
                "Do not call numbers shown in pop-ups and do not install remote-access software for strangers.",
                "Close the browser (force-quit if needed); real security alerts never include a phone number.",
                "If someone already connected to your device, disconnect it from the internet.",
            ),
        ),
        Playbook(
            "investment_fraud",
            "Investment / crypto fraud",
            "Guaranteed high returns, crypto deposits and 'withdraw anytime' promises are hallmarks of investment fraud.",
            (
                "Do not deposit money or crypto; check the platform with your financial regulator first.",
                "Be wary of 'mentors' or new online friends steering you to a trading app.",
                "If you cannot withdraw without paying 'taxes' or 'fees', stop — that is part of the scam.",
            ),
        ),
        Playbook(
            "social_engineering",
            "Emergency / romance pressure",
            "Emotional pressure, secrecy and sudden emergencies are used to rush you into sending money.",
            (
                "Pause and verify the story by calling the person on a number you already know.",
                "Talk to a friend or family member before sending any money.",
                "Never send money to someone you have only met online.",
            ),
        ),
        Playbook(
            "safe_guidance",
            "General safety guidance",
            "No strong scam indicators were found, but stay cautious with unexpected requests.",
            (
                "Verify unexpected requests for money, codes or personal details through an official channel.",
                "Keep your apps and device updated and enable two-factor authentication.",
            ),
        ),
    )
}

CATEGORY_TO_PLAYBOOK: dict[str, str] = {
    "FINANCIAL_WALLET_FRAUD": "fake_mfs_receipt",
    "SPAM": "phishing_link",
    "OTP_HARVESTING": "otp_theft",
    "CREDENTIAL_HARVESTING": "phishing_link",
    "PHISHING_URL": "phishing_link",
    "SUSPICIOUS_URL": "phishing_link",
    "BRAND_IMPERSONATION": "impersonation",
    "IMPERSONATION": "impersonation",
    "ACCOUNT_THREAT": "impersonation",
    "URGENCY": "impersonation",
    "ADVANCE_FEE": "advance_fee",
    "DELIVERY_SCAM": "delivery_scam",
    "TECH_SUPPORT": "tech_support",
    "INVESTMENT_FRAUD": "investment_fraud",
    "PAYMENT_FRAUD": "investment_fraud",
    "SOCIAL_ENGINEERING": "social_engineering",
}

I = re.IGNORECASE
INTENTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shared_otp", re.compile(r"\b(shared|gave|sent|told|entered|typed|provided)\b[^.?!]{0,30}\b(otp|code|pin|password|passcode)\b", I)),
    ("paid_money", re.compile(r"\b(i (?:have )?(?:already )?(?:paid|sent (?:the )?money|transferred|bought (?:the )?gift cards?)|already paid|made (?:a |the )?payment|sent (?:them )?(?:money|btc|bitcoin|crypto|\$\d+))", I)),
    ("installed_app", re.compile(r"\b(install(?:ed)?|download(?:ed)?)\b[^.?!]{0,25}\b(app|anydesk|teamviewer|apk|software|program|quick ?support)\b", I)),
    ("clicked_link", re.compile(r"\b(clicked|opened|tapped|visited|pressed)\b[^.?!]{0,25}\b(link|url|website|site|page|attachment)\b", I)),
    ("shared_info", re.compile(r"\b(shared|gave|sent|provided|entered|filled)\b[^.?!]{0,30}\b(nid|national id|card|account|address|details|information|photo|id|passport|date of birth)\b", I)),
    ("report", re.compile(r"\b(report|complain|police|authorit|where (?:do|can|should) i (?:report|complain))", I)),
    ("legit_check", re.compile(r"\b(is (?:this|it) (?:legit|real|safe|genuine|a scam|fake)|should i (?:trust|reply|click|pay|respond|call))", I)),
    ("explain", re.compile(r"\b(why|how come|what makes|explain|which (?:signs|flags|parts))\b", I)),
)


def detect_intent(message: str) -> str:
    for intent, pattern in INTENTS:
        if pattern.search(message):
            return intent
    return "general"


def select_playbook(threat_category: str, verdict: str, intent: str) -> Playbook:
    if intent == "shared_otp":
        return PLAYBOOKS["otp_theft"]
    if intent == "installed_app":
        return PLAYBOOKS["tech_support"]
    if verdict == "SAFE":
        return PLAYBOOKS["safe_guidance"]
    return PLAYBOOKS[CATEGORY_TO_PLAYBOOK.get(threat_category, "phishing_link")]
