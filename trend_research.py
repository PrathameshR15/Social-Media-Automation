"""Trend & News Research + Topic Analysis module using OpenAI Web Search.

Uses OpenAI's Responses API (`POST /v1/responses`) with the `web_search` tool to:
1. Discover fresh, credible trends across AI, Blockchain, Web3, RWA, FinTech, and technology.
2. Analyse every candidate topic for freshness, credibility, industry relevance, and audience interest.
3. Select the highest-value topics and extract verified facts + grounded source links.

Reports are persisted per profile in `trend_reports/<profile_id>.json` using atomic writes.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

DEFAULT_DOMAINS = [
    "AI & Agentic AI",
    "Trending Technology",
    "Cybersecurity & Digital Trust",
    "Cloud, Semiconductors & Infrastructure",
    "FinTech & Digital Payments",
    "Quantum, Robotics & Deep Tech",
    "SaaS, Startups & Enterprise Tech",
    "Tech Policy, Regulation & Digital Identity",
    "Blockchain, Web3 & RWA",
]
TREND_REPORTS_DIR = os.path.join(os.path.dirname(__file__), "trend_reports")
EVENTS_CALENDAR_FILE = os.path.join(os.path.dirname(__file__), "events_calendar.json")
OPENAI_RESPONSES_URL = "https://api.openai.com/v1/responses"


def get_event_for_date(date_str: Optional[str] = None) -> Optional[Dict[str, str]]:
    """Return matching major event/festival for YYYY-MM-DD (defaults to today UTC if omitted)."""
    if not os.path.exists(EVENTS_CALENDAR_FILE):
        return None
    target = (date_str or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    mm_dd = target[5:10] if len(target) >= 10 else ""
    try:
        with open(EVENTS_CALENDAR_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        for ev in (data.get("events") or []):
            if not isinstance(ev, dict):
                continue
            if ev.get("mm_dd") and str(ev["mm_dd"]).strip() == mm_dd:
                return {
                    "name": str(ev.get("name") or "").strip(),
                    "tech_query": str(ev.get("tech_query") or "").strip(),
                    "caption_hint": str(ev.get("caption_hint") or "").strip(),
                    "image_hint": str(ev.get("image_hint") or "").strip(),
                    "date": target,
                }
            if target in [str(d).strip() for d in (ev.get("dates") or [])]:
                return {
                    "name": str(ev.get("name") or "").strip(),
                    "tech_query": str(ev.get("tech_query") or "").strip(),
                    "caption_hint": str(ev.get("caption_hint") or "").strip(),
                    "image_hint": str(ev.get("image_hint") or "").strip(),
                    "date": target,
                }
    except Exception:
        return None
    return None

CREDIBLE_SOURCE_GUIDANCE = (
    "Prioritize credible, verifiable primary and tier-1 sources such as Reuters, Bloomberg, "
    "Financial Times, CNBC, Wall Street Journal, CoinDesk, The Block, Decrypt, TechCrunch, "
    "The Verge, MIT Technology Review, BIS, IMF, World Economic Forum, government/regulatory "
    "announcements, SEC/MAS/RBI/EU notices, and official company or protocol blogs/docs. "
    "Avoid anonymous social posts, rumors, Telegram leaks, clickbait blogs, hype pieces, "
    "paid press releases, and cryptocurrency price predictions."
)


def _safe_profile_id(profile_id: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", str(profile_id or "default").strip().lower())
    return cleaned or "default"


def _report_path(profile_id: str) -> str:
    os.makedirs(TREND_REPORTS_DIR, exist_ok=True)
    return os.path.join(TREND_REPORTS_DIR, f"{_safe_profile_id(profile_id)}.json")


def load_latest_trend_report(profile_id: str) -> Optional[Dict[str, Any]]:
    path = _report_path(profile_id)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def save_trend_report(profile_id: str, report: Dict[str, Any]) -> str:
    path = _report_path(profile_id)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, path)
    return path


def _profile_context_summary(profile_data: Optional[Dict[str, Any]], profile_id: str) -> Tuple[str, List[str], List[str]]:
    """Extract role, target audience, and topic pillars from a user profile JSON."""
    if not isinstance(profile_data, dict):
        return (
            f"LinkedIn profile ({profile_id})",
            ["Founders", "Enterprise decision makers", "Technology leaders"],
            DEFAULT_DOMAINS[:],
        )

    identity = profile_data.get("identity") or {}
    name = identity.get("name") or profile_data.get("name") or profile_id
    role = (
        identity.get("primary_role")
        or profile_data.get("role")
        or profile_data.get("primary_role")
        or "Technology & Business Leader"
    )

    cs = profile_data.get("content_settings_suggested") or profile_data.get("content_settings") or {}
    audience = cs.get("audience") or profile_data.get("audience") or ["Founders", "Investors", "Enterprise decision makers"]
    if isinstance(audience, str):
        audience = [audience]

    pillars = profile_data.get("topic_pillars") or cs.get("topics") or profile_data.get("topics") or []
    if isinstance(pillars, str):
        pillars = [pillars]
    clean_pillars = [str(p).strip() for p in pillars if str(p).strip()]
    return f"{name} — {role}", [str(a).strip() for a in audience if str(a).strip()], clean_pillars


def _extract_responses_text_and_citations(payload: Dict[str, Any]) -> Tuple[str, List[Dict[str, str]]]:
    """Pull combined output text and grounded url_citation annotations from Responses API payload."""
    text_parts: List[str] = []
    citations: List[Dict[str, str]] = []
    seen_urls = set()

    if isinstance(payload.get("output_text"), str) and payload["output_text"].strip():
        text_parts.append(payload["output_text"])

    for item in payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        for block in item.get("content") or []:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype in ("output_text", "text") and isinstance(block.get("text"), str):
                if not text_parts:
                    text_parts.append(block["text"])
            for ann in block.get("annotations") or []:
                if not isinstance(ann, dict):
                    continue
                if ann.get("type") == "url_citation":
                    url = str(ann.get("url") or "").strip()
                    if url and url not in seen_urls:
                        seen_urls.add(url)
                        citations.append({
                            "title": str(ann.get("title") or "").strip(),
                            "url": url,
                        })

    return "\n".join(text_parts).strip(), citations


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    """Parse JSON object from model output, tolerating markdown code fences or prose wrapping."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty response text from OpenAI Web Search.")

    # Direct parse
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass

    # Fenced ```json ... ```
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        obj = json.loads(fence.group(1))
        if isinstance(obj, dict):
            return obj

    # Outermost {...}
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        obj = json.loads(text[start : end + 1])
        if isinstance(obj, dict):
            return obj

    raise ValueError("Could not parse structured JSON from OpenAI Web Search output.")


def _clamp_score(val: Any, default: int = 0) -> int:
    try:
        n = int(round(float(val)))
        return max(0, min(10, n))
    except Exception:
        return default


def _normalize_url(url: str) -> str:
    return (url or "").strip().rstrip("/")


HYPE_WORDS = (
    "revolutionary", "game-changer", "game changer", "unprecedented",
    "groundbreaking", "world-first", "disruptive", "unstoppable",
    "breakthrough", "miracle", "magic", "superhuman", "agi is here",
)

REJECT_TOPIC_PATTERNS = (
    (r"\b(?:raises?|raised|secures?|secured)\s+(?:\$|usd|rs\.?|₹|€|£)\s?\d", "funding"),
    (r"\bseries\s+[a-d]\b|\bseed\s+round\b|\bvaluation\s+(?:of|hits|reaches)\b", "funding_or_valuation"),
    (r"\b(?:tops?|leads?|ranks?\s+#?1|beats?\s+.{1,25}\s+on)\s+(?:benchmark|leaderboard|mmlu|lmsys|arena)\b", "model_ranking"),
    (r"\bjust\s+launched\b|\bunveils?\s+new\s+feature\b|\bproduct\s+launch\b", "pure_product_launch"),
)

MANUAL_APPROVAL_PATTERNS = (
    (r"\b(?:ai[\s-]?attack|cyber[\s-]?attack|exploit|zero[\s-]?day|ransomware|malware|jailbreak|prompt\s+injection)\b", "ai_attack"),
    (r"\b(?:deepfake|voice\s+clone|synthetic\s+video|synthetic\s+audio|impersonation\s+scam)\b", "deepfake"),
    (r"\b(?:openai|anthropic|google|meta|microsoft|nvidia|amazon|aws|apple|xai|mistral|tcs|infosys|reliance|jio|adani|megaspeed|aperia)\b", "named_company"),
    (r"\b(?:platform\s+regulation|intermediary\s+rules?|it\s+rules?|social[\s-]?media\s+regulation|content\s+moderation|online\s+safety|synthetic\s+content\s+labelling|mandatory\s+labelling)\b", "platform_regulation"),
    (r"\b(?:recommendation\s+algorithm|algorithm(?:ic)?\s+audit|source[\s-]?code\s+disclosure|ranking\s+algorithm)\b", "recommendation_algorithm"),
    (r"\b(?:election|parliament|opposition|ruling\s+party|minister\s+attacks|political\s+party|campaign\s+finance)\b", "political"),
)


def dedupe_source_batches(candidates: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Allow at most ONE topic per source batch (same ministry/date release series or nearby PIB PRID)."""
    kept: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    seen_batches: List[Tuple[str, str, Optional[int]]] = []

    for cand in candidates:
        src = (cand.get("sources") or [{}])[0] if cand.get("sources") else {}
        pub_key = re.sub(r"[^a-z0-9]", "", str(src.get("publisher") or "").lower())[:24]
        date_key = str(cand.get("published_date") or src.get("published_date") or "")[:10]
        url = str(src.get("url") or "")
        m_prid = re.search(r"PRID=(\d+)", url, re.IGNORECASE)
        prid_num = int(m_prid.group(1)) if m_prid else None

        is_same_batch = False
        for s_pub, s_date, s_prid in seen_batches:
            if prid_num is not None and s_prid is not None and abs(prid_num - s_prid) <= 20 and date_key == s_date:
                is_same_batch = True
                break
            if pub_key and date_key and pub_key == s_pub and date_key == s_date:
                is_same_batch = True
                break

        if is_same_batch:
            cand["rejected_reason"] = cand.get("rejected_reason") or "same_source_batch"
            dropped.append(cand)
        else:
            seen_batches.append((pub_key, date_key, prid_num))
            kept.append(cand)

    return kept, dropped


def check_figure_conflicts(topic: Dict[str, Any], recent_history: List[str]) -> Dict[str, Any]:
    """Flag numeric conflicts between this topic and earlier official figures in history (e.g. Aadhaar downloads)."""
    cur_txt = f"{topic.get('title', '')} {topic.get('summary', '')} {' '.join(topic.get('verified_facts') or [])}".lower()
    metric_patterns = (
        ("aadhaar app downloads", r"aadhaar(?:\s+app)?[^.\n]{0,40}?(\d[\d,.]*)\s*(crore|million|lakh)"),
        ("carbon credit payments", r"carbon\s+credit[^.\n]{0,40}?(\d[\d,.]*)\s*(crore|million|lakh)"),
        ("blockchain challenge apps", r"(\d{3,4})\s+applications"),
    )
    conflicts: List[str] = []
    for label, pat in metric_patterns:
        m_cur = re.search(pat, cur_txt, re.IGNORECASE)
        if not m_cur:
            continue
        cur_num = m_cur.group(1).replace(",", "")
        for prev in (recent_history or []):
            m_prev = re.search(pat, str(prev).lower(), re.IGNORECASE)
            if not m_prev:
                continue
            prev_num = m_prev.group(1).replace(",", "")
            if cur_num != prev_num:
                conflicts.append(
                    f"Figure conflict on '{label}': earlier history shows {prev_num}, newer topic shows {cur_num} ({topic.get('published_date') or 'latest'}). Cite the newer figure with its exact date."
                )
                break
    return {"has_conflict": bool(conflicts), "conflicts": conflicts}


def _has_full_url_path(url: str) -> bool:
    from urllib.parse import urlparse
    try:
        p = urlparse((url or "").strip())
        return bool(p.scheme in ("http", "https") and p.netloc and p.path and p.path.strip("/"))
    except Exception:
        return False


def _detect_topic_rejection_reason(raw: Dict[str, Any]) -> str:
    txt = f"{raw.get('title', '')} {raw.get('summary', '')}".lower()
    if str(raw.get("story_type") or "").strip().lower() in ("pure_product_launch", "funding", "valuation", "model_ranking"):
        return str(raw.get("story_type")).strip().lower()
    for pat, label in REJECT_TOPIC_PATTERNS:
        if re.search(pat, txt, re.IGNORECASE):
            return label
    return ""


def _detect_unverified_hype(raw: Dict[str, Any], facts: List[str]) -> List[str]:
    headline_summary = f"{raw.get('title', '')} {raw.get('summary', '')} {raw.get('so_what', '')}".lower()
    facts_low = " ".join(facts).lower()
    flagged = []
    for hw in HYPE_WORDS:
        if hw in headline_summary and hw not in facts_low:
            flagged.append(hw)
    return flagged


def _detect_manual_approval_reasons(raw: Dict[str, Any]) -> List[str]:
    txt = f"{raw.get('title', '')} {raw.get('summary', '')}".lower()
    reasons = []
    for pat, label in MANUAL_APPROVAL_PATTERNS:
        if re.search(pat, txt, re.IGNORECASE) and label not in reasons:
            reasons.append(label)
    return reasons


def enforce_pillar_mix(
    candidates: List[Dict[str, Any]],
    count: int = 3,
    recent_pillars: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Select top topics enforcing: never same pillar twice in a row, max 2 of every 3 in AI pillars."""
    history = list(recent_pillars or [])
    selected: List[Dict[str, Any]] = []
    remaining = [c for c in candidates if not c.get("rejected_reason")]

    for _ in range(count):
        picked = None
        last_pid = str(history[0].get("pillar_id") or "") if history else ""
        recent_ai_count = sum(1 for h in history[:2] if h.get("is_ai"))

        for cand in remaining:
            c_pid = str(cand.get("pillar_id") or cand.get("domain") or "").strip().lower()
            c_is_ai = bool(cand.get("is_ai_pillar"))
            if c_pid and c_pid == last_pid:
                continue
            if c_is_ai and recent_ai_count >= 2:
                continue
            picked = cand
            break

        if not picked and remaining:
            for cand in remaining:
                c_pid = str(cand.get("pillar_id") or cand.get("domain") or "").strip().lower()
                if c_pid != last_pid:
                    picked = cand
                    break
            if not picked:
                picked = remaining[0]

        if not picked:
            break
        selected.append(picked)
        remaining.remove(picked)
        history.insert(0, {
            "pillar_id": str(picked.get("pillar_id") or picked.get("domain") or "").strip().lower(),
            "is_ai": bool(picked.get("is_ai_pillar")),
        })

    return selected


def classify_topic_pillar(title: str, summary: str = "", facts: Optional[List[str]] = None) -> Tuple[str, str, bool]:
    """Deterministic content-based pillar classifier. Returns (pillar_id, pillar_name, is_ai)."""
    txt = f"{title} {summary} {' '.join(facts or [])}".lower()

    # 1. Explicit Quantum
    if any(k in txt for k in ("quantum mission", "quantum computing", "post-quantum", "qubit", "quantum key")):
        return "quantum", "Quantum", False

    # 2. Digital Product Passport (DPP)
    if any(k in txt for k in ("digital product passport", "product passport", "anti-counterfeit", "dpp ")):
        return "dpp", "Digital Product Passport (DPP)", False

    # 3. AI regulation and online safety (labelling, synthetic content, recommendation audits, platform rules)
    if any(k in txt for k in ("labelling", "labeling", "provenance metadata", "synthetic content", "ai-generated content", "recommendation algorithm", "online safety", "algorithm source-code", "content moderation", "it rules", "platform regulation")):
        return "ai_regulation_safety", "AI regulation and online safety", True

    # 4. AI Security
    if any(k in txt for k in ("ai attack", "ai security", "deepfake", "prompt injection", "jailbreak", "cert-in", "cybersecurity", "ai safety", "model red-team")):
        return "ai_security", "AI security", True

    # 5. AI agents and governance (agent frameworks, autonomous workflows, enterprise AI governance)
    if any(k in txt for k in ("ai agent", "agentic ai", "ai governance", "ai traceability", "ai rules", "ai act")):
        return "ai_agents_governance", "AI agents and governance", True

    # 5. AI in government (public service delivery, multilingual/Bhashini, pension/citizen AI)
    if any(k in txt for k in ("bhashini", "indiaai", "multilingual ai", "pension", "public service delivery", "citizen service", "govtech ai")) and any(k in txt for k in ("ai ", "artificial intelligence", "multilingual", "machine learning")):
        return "ai_in_government", "AI in government", True

    # 6. AI models, compute & chips (India angle)
    if any(k in txt for k in ("nvidia", "gpu", "semiconductor", "chip", "supercomputing", "data centre", "data center", "compute", "ai model", "foundation model")):
        return "ai_models_compute_chips_india", "AI models, compute and chips (India angle)", True

    # 7. Tokenisation (RWA ONLY — NEVER card/payment tokens!)
    is_payment_card_token = any(k in txt for k in ("card token", "token requestor", "payment token", "upi", "bharat qr", "merchant payment", "payment aggregator", "payment direction", "payment governance"))
    if not is_payment_card_token and any(k in txt for k in ("tokenised bill", "tokenized bill", "tokenised bond", "tokenized bond", "rwa", "real-world asset", "digital asset platform", "digital debt", "carbon credit", "asset tokenisation", "asset tokenization", "tokenised deposit", "tokenized deposit", "cbdc")):
        return "tokenisation", "Tokenisation (RWA)", False

    # 8. E-governance blockchain (ONLY confirmed blockchain / ledger / smart contract in government!)
    has_confirmed_bc = any(k in txt for k in ("blockchain", "distributed ledger", "smart contract", "on-chain", "hyperledger"))
    if has_confirmed_bc and any(k in txt for k in ("government", "meity", "cvm", "regulator", "ministry", "public sector", "e-governance", "egovernance", "land record", "certificate")):
        return "egovernance_blockchain", "E-governance blockchain", False

    # 9. General E-governance and DPI (UPI, RBI payment rules, card tokens, DIGIPIN, geocoding, non-blockchain land records!)
    if is_payment_card_token or any(k in txt for k in ("digipin", "geocod", "addressing", "dpi", "digital public infrastructure", "aadhaar", "digilocker", "land-record", "land record", "e-governance", "egovernance", "public infrastructure")):
        return "e_governance_dpi", "E-governance and DPI", False

    if has_confirmed_bc:
        return "egovernance_blockchain", "E-governance blockchain", False

    return "other_emerging_tech", "Other emerging tech", False


def detect_legal_status(title: str, summary: str = "", facts: Optional[List[str]] = None) -> Tuple[str, str]:
    """Return (legal_status, required_caveat) so proposals/consultations are never phrased as final rules."""
    txt = f"{title} {summary} {' '.join(facts or [])}".lower()
    if any(k in txt for k in ("consultation", "public comments", "invites comments", "feedback before", "seeking comments")):
        return "consultation", "Consultation/draft paper — NOT a final rule. State release date and public-comment deadline in caption."
    if any(k in txt for k in ("proposes", "proposed", "draft rule", "draft framework", "explores", "plans to")):
        return "proposal", "Proposal/exploratory item — NOT final or enacted yet. State clearly that it is proposed/under review."
    if any(k in txt for k in ("charged", "indicted", "arrested", "sued", "alleged")):
        return "charge", "Criminal/legal charge (allegation) — NOT a conviction. Use 'charged with' / 'alleged'."
    if any(k in txt for k in ("master direction", "consolidated", "notification", "final rule", "enacted", "takes effect", "came into force", "mandated", "directions")):
        return "final_rule", "Official issued direction/final rule — cite exact issuing authority and date."
    if any(k in txt for k in ("pilot", "trial", "test network", "sandbox", "hackathon", "challenge", "mvp")):
        return "pilot", "Pilot/programme stage — NOT full commercial or nationwide deployment."
    return "announcement", "Official announcement — stick strictly to reported scope and date."


def compute_rule_score(
    topic: Dict[str, Any],
    today_str: str = "",
    is_duplicate: bool = False,
    max_history_similarity: float = 0.0,
    partial_overlap: bool = False,
) -> Dict[str, Any]:
    """Granular deterministic 0-100 rule-based score (age decay by day, fact depth, source depth, novelty)."""
    from datetime import date as _date
    srcs = topic.get("sources") or []
    src_blob = " ".join(f"{s.get('url', '')} {s.get('publisher', '')}" for s in srcs).lower()
    has_nums = bool(re.search(r"\b\d+(?:\.\d+)?\b", " ".join(topic.get("verified_facts") or [])))

    # 1. Source depth (0-25)
    if any(d in src_blob for d in (".gov.in", ".gov.", "pib.gov", "rbi.org.in", "sebi.gov.in", "meity.gov", "mas.gov", "bis.org", "police.gov", "cert-in.org", "isro.gov", "indiaai.gov", "bhashini.gov")):
        s_source = 25 if (topic.get("has_full_primary_url") and has_nums) else 20
        src_tier = "official_gov_regulator"
    elif any(d in src_blob for d in ("reuters", "bloomberg", "ft.com", "financial times", "wsj", "cnbc", "bbc", "mit technology review")):
        s_source = 17
        src_tier = "tier1_press"
    elif any(d in src_blob for d in ("openai.com", "anthropic.com", "blog.google", "about.fb.com", "nvidia.com")):
        s_source = 13
        src_tier = "official_company_blog"
    else:
        s_source = 6
        src_tier = "secondary_or_other"

    # 2. Age decay by day (0-25)
    pub = str(topic.get("published_date") or (srcs[0].get("published_date") if srcs else "") or "")[:10]
    age_days: Optional[int] = None
    try:
        ref = _date.fromisoformat(today_str[:10]) if today_str else datetime.now(timezone.utc).date()
        age_days = max(0, (ref - _date.fromisoformat(pub)).days)
    except Exception:
        age_days = None

    if age_days is None:
        s_age = 5
    elif age_days == 0:
        s_age = 25
    elif age_days == 1:
        s_age = 22
    elif age_days == 2:
        s_age = 19
    elif age_days == 3:
        s_age = 16
    elif age_days == 4:
        s_age = 13
    elif age_days == 5:
        s_age = 10
    elif age_days == 6:
        s_age = 7
    elif age_days == 7:
        s_age = 4
    else:
        s_age = 0

    # 3. India link present (0-15)
    txt = f"{topic.get('title', '')} {topic.get('summary', '')} {topic.get('so_what', '')}".lower()
    if any(k in txt for k in ("india", "indian", "rbi", "sebi", "meity", "upi", "maharashtra", "delhi", "bengaluru", "bhashini", "digipin", "npci", "pib", "isro", "cert-in", "rupee", "₹", "crore", "lakh")):
        s_india = 15
    elif any(k in txt for k in ("exporter", "global", "cross-border", "chip export", "nvidia", "eu ", "singapore", "bis ")):
        s_india = 10
    else:
        s_india = 0

    # 4. Number of verified facts (0-20)
    n_facts = len(topic.get("verified_facts") or [])
    if n_facts >= 5:
        s_facts = 20
    elif n_facts == 4:
        s_facts = 17
    elif n_facts == 3:
        s_facts = 14
    elif n_facts == 2:
        s_facts = 10
    elif n_facts == 1:
        s_facts = 5
    else:
        s_facts = 0

    # 5. Novelty vs last 10 (0-15, smooth similarity penalty)
    if is_duplicate:
        s_novel = 0
    elif max_history_similarity > 0:
        s_novel = max(0, round(15 * (1.0 - min(1.0, max_history_similarity * 1.6))))
    elif partial_overlap:
        s_novel = 8
    else:
        s_novel = 15

    total = s_source + s_age + s_india + s_facts + s_novel
    return {
        "rule_score": total,
        "age_days": age_days,
        "source_tier": src_tier,
        "breakdown": {
            "source_depth": s_source,
            "age_decay": s_age,
            "india_link": s_india,
            "verified_facts": s_facts,
            "novelty_vs_last_10": s_novel,
        },
    }


def _normalize_topic(
    raw: Dict[str, Any],
    search_citation_urls: set,
    citation_titles: Dict[str, str],
    ai_pillar_ids: Optional[set] = None,
) -> Dict[str, Any]:
    scores_in = raw.get("scores") or {}
    freshness = _clamp_score(scores_in.get("freshness"))
    credibility = _clamp_score(scores_in.get("credibility"))
    industry_relevance = _clamp_score(scores_in.get("industry_relevance"))
    audience_interest = _clamp_score(scores_in.get("audience_interest"))
    total_score = freshness + credibility + industry_relevance + audience_interest
    weighted_score = round(
        (freshness * 0.25 + credibility * 0.30 + industry_relevance * 0.25 + audience_interest * 0.20) * 10,
        1,
    )

    sources_out: List[Dict[str, Any]] = []
    seen = set()
    for src in raw.get("sources") or []:
        if isinstance(src, str):
            url = src.strip()
            title = citation_titles.get(_normalize_url(url), "")
            publisher = ""
            published_date = ""
        elif isinstance(src, dict):
            url = str(src.get("url") or "").strip()
            title = str(src.get("title") or citation_titles.get(_normalize_url(url), "")).strip()
            publisher = str(src.get("publisher") or "").strip()
            published_date = str(src.get("published_date") or "").strip()
        else:
            continue

        norm = _normalize_url(url)
        if not norm.startswith(("http://", "https://")) or norm in seen:
            continue
        seen.add(norm)
        sources_out.append({
            "title": title,
            "url": url,
            "publisher": publisher,
            "published_date": published_date,
            "has_full_path": _has_full_url_path(url),
            "verified_by_search": norm in search_citation_urls,
        })

    facts = [str(f).strip() for f in (raw.get("verified_facts") or []) if str(f).strip()]
    # Deterministic content-based pillar classification (overrides sloppy LLM labels!)
    pillar_id, pillar_name, is_ai_pillar = classify_topic_pillar(
        str(raw.get("title") or ""),
        str(raw.get("summary") or ""),
        facts,
    )
    legal_status, required_caveat = detect_legal_status(
        str(raw.get("title") or ""),
        str(raw.get("summary") or ""),
        facts,
    )
    pub_date = str(raw.get("published_date") or (sources_out[0].get("published_date") if sources_out else "") or "").strip()
    founder_checks = [str(c).strip() for c in (raw.get("founder_checks") or []) if str(c).strip()][:3]
    so_what = str(raw.get("so_what") or raw.get("suggested_angle") or "").strip()

    rejected_reason = _detect_topic_rejection_reason(raw)
    unverified_hype = _detect_unverified_hype(raw, facts)
    if unverified_hype and not rejected_reason:
        rejected_reason = f"unverified_hype: {', '.join(unverified_hype)}"
    if len(founder_checks) < 2 and not rejected_reason:
        rejected_reason = f"insufficient_founder_checks ({len(founder_checks)} < 2)"
    manual_reasons = _detect_manual_approval_reasons(raw)

    topic_obj: Dict[str, Any] = {
        "title": str(raw.get("title") or "").strip(),
        "domain": pillar_name,
        "pillar_id": pillar_id,
        "pillar_name": pillar_name,
        "is_ai_pillar": is_ai_pillar,
        "legal_status": legal_status,
        "required_caveat": required_caveat,
        "published_date": pub_date,
        "summary": str(raw.get("summary") or "").strip(),
        "so_what": so_what,
        "founder_checks": founder_checks,
        "founder_checks_note": "Engine-suggested checks (not stated by the primary source).",
        "why_selected": str(raw.get("why_selected") or "").strip(),
        "suggested_angle": str(raw.get("suggested_angle") or so_what).strip(),
        "scores": {
            "freshness": freshness,
            "credibility": credibility,
            "industry_relevance": industry_relevance,
            "audience_interest": audience_interest,
            "total": total_score,
            "max_total": 40,
            "weighted_score": weighted_score,
            "model_score": weighted_score,
        },
        "verified_facts": facts,
        "sources": sources_out,
        "has_verified_search_link": any(s.get("verified_by_search") for s in sources_out),
        "has_full_primary_url": any(s.get("has_full_path") for s in sources_out),
        "requires_manual_approval": bool(manual_reasons),
        "manual_approval_reasons": manual_reasons,
        "rejected_reason": rejected_reason,
    }
    rs = compute_rule_score(topic_obj, today_str=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    topic_obj["scores"]["rule_score"] = rs["rule_score"]
    topic_obj["scores"]["rule_breakdown"] = rs["breakdown"]
    topic_obj["scores"]["source_tier"] = rs["source_tier"]
    topic_obj["age_days"] = rs["age_days"]
    return topic_obj


def _call_openai_web_search(
    openai_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout: int = 150,
) -> Dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {openai_key}",
        "Content-Type": "application/json",
    }

    last_error = ""
    for tool_type in ("web_search", "web_search_preview"):
        body = {
            "model": model,
            "tools": [{"type": tool_type}],
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        res = requests.post(OPENAI_RESPONSES_URL, headers=headers, json=body, timeout=timeout)
        if res.status_code == 200:
            return res.json()

        err_text = res.text[:500]
        last_error = f"HTTP {res.status_code}: {err_text}"
        # Only fall back to web_search_preview if the tool type itself is unsupported
        if res.status_code == 400 and tool_type == "web_search" and ("web_search" in err_text.lower() or "tool" in err_text.lower()):
            continue
        break

    raise RuntimeError(f"OpenAI Web Search failed ({last_error})")


def research_and_analyze_trends(
    openai_key: str,
    model: str = "gpt-6.3-astra",
    profile_id: str = "default",
    profile_data: Optional[Dict[str, Any]] = None,
    domains: Optional[List[str]] = None,
    custom_query: str = "",
    days_back: int = 7,
    max_topics: int = 5,
    candidate_count: int = 8,
    save_report: bool = True,
) -> Dict[str, Any]:
    """Run live OpenAI Web Search + Topic Analysis for a specific profile."""
    if not (openai_key or "").strip():
        raise ValueError("OPENAI_API_KEY is missing. Add it in .env or User Settings.")

    pid = _safe_profile_id(profile_id)
    chosen_model = (model or "gpt-6.3-astra").strip() or "gpt-6.3-astra"
    chosen_domains = [str(d).strip() for d in (domains or DEFAULT_DOMAINS) if str(d).strip()]
    if not chosen_domains:
        chosen_domains = DEFAULT_DOMAINS[:]

    days_back = max(1, min(30, int(days_back or 7)))
    max_topics = max(1, min(10, int(max_topics or 5)))
    candidate_count = max(max_topics, min(12, int(candidate_count or 8)))

    profile_label, audience_list, pillars_list = _profile_context_summary(profile_data, pid)
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    weighted_pillars = (profile_data or {}).get("weighted_pillars") if isinstance(profile_data, dict) else None
    approved_sources = (profile_data or {}).get("approved_sources") if isinstance(profile_data, dict) else None
    trend_signals = (profile_data or {}).get("trend_signals") if isinstance(profile_data, dict) else None
    ai_max_age = int((profile_data or {}).get("ai_topic_max_age_days") or days_back)

    wp_block = ""
    if isinstance(weighted_pillars, list) and weighted_pillars:
        wp_lines = [
            f"  - {p.get('id')}: {p.get('name')} (weight {p.get('weight')}%, {'AI' if p.get('is_ai') else 'non-AI'})"
            for p in weighted_pillars if isinstance(p, dict)
        ]
        wp_block = "\nWEIGHTED PILLARS (use exact pillar_id):\n" + "\n".join(wp_lines) + "\n"
    src_block = (
        "\nPREFERRED APPROVED PRIMARY SOURCES: " + ", ".join(str(s) for s in approved_sources) + "\n"
        if isinstance(approved_sources, list) and approved_sources else ""
    )
    sig_block = (
        "\nTREND SIGNALS (HINTS ONLY — never cite a trend list as the source; every topic MUST have a fetchable primary source URL with a full path and exact publication date): "
        + ", ".join(str(s) for s in trend_signals) + "\n"
        if isinstance(trend_signals, list) and trend_signals else ""
    )

    system_prompt = (
        "You are a senior technology, AI, & Web3 research analyst performing Trend & News Research "
        "and Topic Analysis using live web search.\n"
        f"{CREDIBLE_SOURCE_GUIDANCE}\n"
        "STRICT FACTUAL & EDITORIAL RULES:\n"
        "- Never invent statistics, dates, quotes, partnerships, or URLs.\n"
        "- Every source URL MUST come directly from your web search results and include a full article/release path (no bare homepages).\n"
        "- REJECT pure product-launch announcements, funding/valuation rounds, and model-ranking/benchmark leaderboard stories.\n"
        "- NO hype wording (revolutionary, game-changer, groundbreaking, unprecedented, disruptive) unless quoted directly from the primary source.\n"
        "- TITLES MUST FOLLOW SOURCE WORDING & STATUS: use 'MeitY consults on...' for consultation papers (never 'India proposes' or 'India mandates'), 'X charged with alleged...' for charges, and exact official scheme/programme names.\n"
        "- Every topic MUST include a 1-line 'so_what' for government or enterprise founders and 2-3 concrete 'founder_checks'.\n"
        "- Return ONLY valid JSON matching the requested schema (no markdown commentary outside JSON)."
    )

    custom_clause = f"\nAdditional focus query: {custom_query.strip()}" if (custom_query or "").strip() else ""
    pillars_clause = ", ".join(pillars_list[:8]) if pillars_list else ", ".join(chosen_domains)
    audience_clause = ", ".join(audience_list[:6]) if audience_list else "Founders, Investors, Enterprise decision makers"

    user_prompt = (
        f"Today's date (UTC): {today_str}\n"
        f"Lookback window: last {days_back} days (for AI pillars strictly last {ai_max_age} days).\n"
        f"Target domains: {', '.join(chosen_domains)}\n"
        f"Profile context: {profile_label}\n"
        f"Profile audience: {audience_clause}\n"
        f"Profile content pillars: {pillars_clause}{custom_clause}\n"
        f"{wp_block}{src_block}{sig_block}\n"
        "TASK:\n"
        f"1. Use web search to discover up to {candidate_count} recent, credible news items tilted toward AI + emerging tech while keeping e-governance blockchain / tokenisation in the mix.\n"
        "   - PILLAR MIX: Weight toward AI + emerging tech while keeping blockchain/tokenisation/e-governance around 30% of weekly posts. Never repeat the exact same pillar back-to-back (5 distinct pillars are NOT required).\n"
        "   - GEO SCOPE: Prioritize India-first stories (MeitY, RBI, SEBI, IndiaAI, Bhashini, PIB, CERT-In, ISRO, NPCI), AND include major GLOBAL tech/AI/policy/blockchain stories that DIRECTLY affect India (e.g. US chip export controls impacting Indian AI infra, EU AI/DPP/digital-identity rules impacting Indian exporters & SaaS, BIS/FATF/MAS/HKMA cross-border rules, major AI lab policy/safety shifts affecting Indian developers). Skip global stories with no real India impact (e.g. local US retail).\n"
        "   - For every topic, state in 'so_what' the concrete impact on Indian government/enterprise founders.\n"
        "2. For each candidate topic, analyse and score (integers 1-10):\n"
        "   - freshness (how recent and timely)\n"
        "   - credibility (authority of primary source and corroboration)\n"
        "   - industry_relevance (importance to government / enterprise founders)\n"
        "   - audience_interest (value to the profile audience above)\n"
        f"3. Select the top {max_topics} most valuable topics, ranked highest value first.\n"
        "4. Include exact verified facts (with dates/figures only if stated by primary sources), full-path source URL, publication date, 1-line so_what, and 2-3 concrete founder_checks.\n\n"
        "Return ONLY this JSON object shape:\n"
        "{\n"
        '  "research_summary": "2-3 sentence overview of key themes found",\n'
        '  "topics_considered": 8,\n'
        '  "selected_topics": [\n'
        "    {\n"
        '      "title": "Concise specific topic title",\n'
        '      "domain": "Specific short domain label",\n'
        '      "pillar_id": "exact id from weighted_pillars",\n'
        '      "pillar_name": "readable pillar name",\n'
        '      "is_ai_pillar": true,\n'
        '      "published_date": "YYYY-MM-DD",\n'
        '      "summary": "2-3 factual sentences",\n'
        '      "so_what": "One crisp line: so what for government or enterprise founders",\n'
        '      "founder_checks": [\n'
        '        "Concrete check 1",\n'
        '        "Concrete check 2",\n'
        '        "Concrete check 3"\n'
        '      ],\n'
        '      "scores": {\n'
        '        "freshness": 9,\n'
        '        "credibility": 9,\n'
        '        "industry_relevance": 9,\n'
        '        "audience_interest": 8\n'
        "      },\n"
        '      "why_selected": "1-2 sentences explaining why this topic beat weaker candidates",\n'
        '      "verified_facts": [\n'
        '        "Fact 1 directly supported by a source (include date/figure if present)",\n'
        '        "Fact 2 directly supported by a source"\n'
        "      ],\n"
        '      "sources": [\n'
        "        {\n"
        '          "title": "Article or page title",\n'
        '          "url": "https://...",\n'
        '          "publisher": "Publisher name",\n'
        '          "published_date": "YYYY-MM-DD or empty if unknown"\n'
        "        }\n"
        "      ],\n"
        '      "suggested_angle": "Practical LinkedIn angle suited to the profile"\n'
        "    }\n"
        "  ],\n"
        '  "discarded_notes": "Brief note on any weak/unverified/outdated angles excluded"\n'
        "}"
    )

    api_payload = _call_openai_web_search(
        openai_key=openai_key.strip(),
        model=chosen_model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )

    raw_text, search_citations = _extract_responses_text_and_citations(api_payload)
    parsed = _extract_json_object(raw_text)

    search_citation_urls = {_normalize_url(c["url"]) for c in search_citations if c.get("url")}
    citation_titles = {_normalize_url(c["url"]): c.get("title", "") for c in search_citations if c.get("url")}

    ai_pillar_ids = {
        str(p.get("id") or "").strip().lower()
        for p in ((profile_data or {}).get("weighted_pillars") or [])
        if isinstance(p, dict) and p.get("is_ai")
    } or {"ai_agents_governance", "ai_in_government", "ai_models_compute_chips_india", "ai_security"}

    normalized_topics: List[Dict[str, Any]] = []
    for raw_topic in parsed.get("selected_topics") or []:
        if not isinstance(raw_topic, dict):
            continue
        t = _normalize_topic(raw_topic, search_citation_urls, citation_titles, ai_pillar_ids=ai_pillar_ids)
        if t.get("title"):
            normalized_topics.append(t)

    normalized_topics.sort(
        key=lambda x: (x["scores"].get("rule_score", 0), x["scores"]["weighted_score"]),
        reverse=True,
    )
    deduped_batch, _ = dedupe_source_batches(normalized_topics)
    selected = enforce_pillar_mix(deduped_batch, count=max_topics)

    report: Dict[str, Any] = {
        "profile_id": pid,
        "profile_label": profile_label,
        "model": chosen_model,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "days_back": days_back,
        "domains": chosen_domains,
        "custom_query": (custom_query or "").strip(),
        "research_summary": str(parsed.get("research_summary") or "").strip(),
        "topics_considered": int(parsed.get("topics_considered") or len(normalized_topics)),
        "selected_topics": selected,
        "discarded_notes": str(parsed.get("discarded_notes") or "").strip(),
        "search_citations": search_citations,
    }

    if save_report:
        save_trend_report(pid, report)

    return report


def build_caption_brief(topic_entry: Dict[str, Any]) -> str:
    """Format a selected trend topic into a strictly grounded brief for caption generation."""
    lines = [
        f"Domain: {topic_entry.get('domain', 'Technology')}",
        f"Summary: {topic_entry.get('summary', '')}",
    ]
    facts = topic_entry.get("verified_facts") or []
    if facts:
        lines.append("Verified facts (use only these, do not invent extra numbers):")
        for fact in facts:
            lines.append(f"- {fact}")
    sources = topic_entry.get("sources") or []
    if sources:
        lines.append("Sources:")
        for src in sources[:4]:
            pub = f" ({src['publisher']})" if src.get("publisher") else ""
            dt = f" [{src['published_date']}]" if src.get("published_date") else ""
            lines.append(f"- {src.get('title') or src.get('url')}{pub}{dt}: {src.get('url')}")
    if topic_entry.get("suggested_angle"):
        lines.append(f"Suggested angle: {topic_entry['suggested_angle']}")
    return "\n".join(lines).strip()
