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


def _normalize_topic(
    raw: Dict[str, Any],
    search_citation_urls: set,
    citation_titles: Dict[str, str],
) -> Dict[str, Any]:
    scores_in = raw.get("scores") or {}
    freshness = _clamp_score(scores_in.get("freshness"))
    credibility = _clamp_score(scores_in.get("credibility"))
    industry_relevance = _clamp_score(scores_in.get("industry_relevance"))
    audience_interest = _clamp_score(scores_in.get("audience_interest"))
    total_score = freshness + credibility + industry_relevance + audience_interest
    # Weighted 0-100 score emphasizing credibility & relevance slightly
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
            "verified_by_search": norm in search_citation_urls,
        })

    facts = [str(f).strip() for f in (raw.get("verified_facts") or []) if str(f).strip()]
    return {
        "title": str(raw.get("title") or "").strip(),
        "domain": str(raw.get("domain") or "Technology").strip(),
        "summary": str(raw.get("summary") or "").strip(),
        "why_selected": str(raw.get("why_selected") or "").strip(),
        "suggested_angle": str(raw.get("suggested_angle") or "").strip(),
        "scores": {
            "freshness": freshness,
            "credibility": credibility,
            "industry_relevance": industry_relevance,
            "audience_interest": audience_interest,
            "total": total_score,
            "max_total": 40,
            "weighted_score": weighted_score,
        },
        "verified_facts": facts,
        "sources": sources_out,
        "has_verified_search_link": any(s.get("verified_by_search") for s in sources_out),
    }


def _call_openai_web_search(
    openai_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout: int = 90,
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

    system_prompt = (
        "You are a senior technology & Web3 research analyst performing Trend & News Research "
        "and Topic Analysis using live web search.\n"
        f"{CREDIBLE_SOURCE_GUIDANCE}\n"
        "STRICT FACTUAL RULES:\n"
        "- Never invent statistics, dates, quotes, partnerships, or URLs.\n"
        "- Every source URL MUST come directly from your web search results.\n"
        "- No price predictions, trading calls, or investment advice.\n"
        "- Return ONLY valid JSON matching the requested schema (no markdown commentary outside JSON)."
    )

    custom_clause = f"\nAdditional focus query: {custom_query.strip()}" if (custom_query or "").strip() else ""
    pillars_clause = ", ".join(pillars_list[:8]) if pillars_list else ", ".join(chosen_domains)
    audience_clause = ", ".join(audience_list[:6]) if audience_list else "Founders, Investors, Enterprise decision makers"

    user_prompt = (
        f"Today's date (UTC): {today_str}\n"
        f"Lookback window: last {days_back} days.\n"
        f"Target domains: {', '.join(chosen_domains)}\n"
        f"Profile context: {profile_label}\n"
        f"Profile audience: {audience_clause}\n"
        f"Profile content pillars: {pillars_clause}{custom_clause}\n\n"
        "TASK:\n"
        f"1. Use web search to discover up to {candidate_count} recent, credible news items or trends "
        "across the FULL spectrum of modern technology — AI, Agentic AI, Cybersecurity, Cloud, Semiconductors, "
        "Quantum, Robotics, SaaS, Startups, Tech Policy/Regulation, Digital Identity, FinTech, Payments, "
        "Blockchain, Web3, and RWA (do NOT restrict yourself to blockchain or tokenization!).\n"
        "   Ensure genuine variety across DIFFERENT domains among the candidates.\n"
        "2. For each candidate topic, analyse and score (integers 1-10):\n"
        "   - freshness (how recent and timely)\n"
        "   - credibility (authority of sources and corroboration)\n"
        "   - industry_relevance (importance to AI/Blockchain/Web3/RWA/FinTech)\n"
        "   - audience_interest (value to the profile audience above)\n"
        f"3. Select the top {max_topics} most valuable topics, ranked highest value first.\n"
        "4. For each selected topic, extract 2-4 verified concrete facts (with exact dates/figures only if stated by sources) "
        "and include the exact source links returned by web search.\n\n"
        "Return ONLY this JSON object shape:\n"
        "{\n"
        '  "research_summary": "2-3 sentence overview of key themes found",\n'
        '  "topics_considered": 8,\n'
        '  "selected_topics": [\n'
        "    {\n"
        '      "title": "Concise specific topic title",\n'
        '      "domain": "Specific short domain label (e.g. AI, Cybersecurity, Semiconductors, Quantum, Cloud, FinTech, Policy, Robotics, SaaS, Blockchain, Web3, RWA)",\n'
        '      "summary": "2-3 factual sentences",\n'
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

    normalized_topics: List[Dict[str, Any]] = []
    for raw_topic in parsed.get("selected_topics") or []:
        if not isinstance(raw_topic, dict):
            continue
        t = _normalize_topic(raw_topic, search_citation_urls, citation_titles)
        if t.get("title"):
            normalized_topics.append(t)

    normalized_topics.sort(
        key=lambda x: (x["scores"]["weighted_score"], x["scores"]["total"]),
        reverse=True,
    )
    selected = normalized_topics[:max_topics]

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
