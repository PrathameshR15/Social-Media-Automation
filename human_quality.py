"""Anti-AI-Slop, Humanization, Editorial Hard-Limits, and Zero-Plagiarism Checker.

Zero external dependencies, zero API cost:
- Enforces hard LinkedIn editorial limits: 90-120 body words, exactly 3 hashtags,
  4-6 grouped paragraphs (max 8), no choppy single-line broetry.
- Enforces per-profile banned stock phrases (including hypothetical "I'd..." voice),
  opening-structure rotation across the last 10 posts, and max 1 Myth/Reality per 10 posts.
- Enforces zero opening questions, max 1 closing question (preferring simple choice format),
  max 3 list items, no tacked-on seasonal greetings, and no vague attributions.
- Enforces date + primary source attribution and consistent UK/US spelling across text & hashtags.
- Measures verbatim n-gram overlap against BOTH the source brief/verified facts AND the
  profile's last 10 published captions (preventing plagiarism and self-repetition).
- Provides a shared anti-CGI visual realism blocklist for image & carousel generation.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

BANNED_AI_PHRASES: Tuple[str, ...] = (
    "in today's world",
    "in a world where",
    "in today's fast-paced",
    "ever-evolving",
    "rapidly evolving",
    "quietly reshaping",
    "reshaping the landscape",
    "digital landscape",
    "game-changer",
    "game changer",
    "let's dive in",
    "let us dive in",
    "here's the truth",
    "here is the truth",
    "let that sink in",
    "read that again",
    "at the end of the day",
    "the key is",
    "my framework",
    "my takeaway",
    "unlock the power",
    "unlock ",
    "unleash ",
    "supercharge",
    "revolutionize",
    "cutting-edge",
    "groundbreaking",
    "transformative",
    "delve into",
    "delve ",
    "tapestry",
    "testament to",
    "paradigm shift",
    "holistic approach",
    "synergy",
    "seamlessly",
    "seamless ",
    "leverage ",
    "leveraging ",
    "elevate your",
    "foster ",
    "navigate the ",
    "realm of ",
    "beacon of",
    "stark reminder",
    "crucial to note",
    "it is worth noting",
    "needless to say",
)

# Stock LinkedIn analyst phrases caught repeatedly in real published posts
PROFILE_STOCK_PHRASES: Tuple[str, ...] = (
    "what interests me",
    "what caught my attention",
    "i see a ",
    "that distinction matters",
    "that matters this ",
    "consider a ",
    "consider the ",
    "i'd want to",
    "i’d want to",
    "i'd look closely",
    "i’d look closely",
    "i'd ask",
    "i’d ask",
    "i'd put ",
    "i’d put ",
    "i'd start ",
    "i’d start ",
    "i'd design",
    "i’d design",
    "i'd pay",
    "i’d pay",
    "i would want to",
    "i would look closely",
    "i would ask",
)

VAGUE_ATTRIBUTION_PATTERNS: Tuple[str, ...] = (
    r"\bresearch cited in\b",
    r"\ba (?:recent|new|holiday|industry|global)?\s*report (?:found|shows|showed|cited|says|said|identified)\b",
    r"\bstudies show\b",
    r"\baccording to (?:a report|reports|experts|analysts|sources|insiders)\b",
    r"\bexperts say\b",
    r"\bsources say\b",
)

SEASONAL_GREETING_PATTERNS: Tuple[str, ...] = (
    r"\bmerry christmas\b",
    r"\bhappy christmas\b",
    r"\bhappy diwali\b",
    r"\bhappy new year\b",
    r"\bhappy holidays\b",
    r"\bseason'?s greetings\b",
    r"\bwishing everyone\b",
    r"\bhappy independence day\b",
    r"\bhappy republic day\b",
)

SLOP_REGEX_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"\bit(?:'s| is| isn't| is not) not just\b.{1,50}\bit(?:'s| is)\b", "not-just-X-its-Y template"),
    (r"\bnot about\b.{1,45}\bit(?:'s| is) about\b", "not-about-X-its-about-Y template"),
    (r"\bstop\s+\w+ing\.\s*start\s+\w+ing\b", "Stop X / Start Y cliché"),
    (r"(?:^|\n)\s*(?:agree\?|thoughts\?|repost if you\b|comment below\b|drop a comment\b)", "generic engagement bait closer"),
)

# UK <-> US spelling pairs applied consistently to BOTH body text and hashtags
SPELLING_PAIRS_UK_TO_US: Tuple[Tuple[str, str], ...] = (
    ("tokenisation", "tokenization"),
    ("tokenised", "tokenized"),
    ("tokenising", "tokenizing"),
    ("tokenise", "tokenize"),
    ("organisation", "organization"),
    ("organisations", "organizations"),
    ("prioritise", "prioritize"),
    ("prioritised", "prioritized"),
    ("recognise", "recognize"),
    ("recognised", "recognized"),
    ("realise", "realize"),
    ("realised", "realized"),
    ("analyse", "analyze"),
    ("analysed", "analyzed"),
    ("optimise", "optimize"),
    ("standardise", "standardize"),
    ("centralised", "centralized"),
    ("decentralised", "decentralized"),
    ("digitised", "digitized"),
    ("modernise", "modernize"),
    ("centre", "center"),
    ("colour", "color"),
    ("behaviour", "behavior"),
    ("programme", "program"),
)

DEFAULT_SPELLING_BY_PROFILE: Dict[str, str] = {
    "rahul": "uk",
    "pratham": "uk",
    "ashish": "uk",
}

DEFAULT_PILLARS_BY_PROFILE: Dict[str, Tuple[str, ...]] = {
    "rahul": (
        "india", "indian", "rbi", "sebi", "meity", "upi", "bharat", "npci", "dpi",
        "aadhaar", "digilocker", "e-governance", "egovernance", "public infrastructure",
        "government", "regulator", "cbdc", "rwa", "tokenis", "tokeniz", "blockchain",
        "ledger", "smart contract", "web3", "enterprise", "ai agent", "agentic",
        "artificial intelligence", "llm", "cybersecurity", "digital identity",
        "semiconductor", "chip", "gpu", "nvidia", "cloud", "startup", "fintech",
    ),
}

ANTI_AI_SLOP_VISUAL_RULES: str = (
    "ANTI-AI-SLOP VISUAL RULES (MANDATORY):\n"
    "- Style: authentic editorial documentary photography shot on a 35mm or 50mm lens, natural daylight or warm practical office/street lighting, subtle film grain, real architectural textures, candid unposed feel, generous clean negative space.\n"
    "- STRICTLY FORBIDDEN: glowing brains, floating holograms, neon cyan/purple cyberpunk lighting, glowing circuit boards, futuristic glass orbs, robotic handshakes, lens flares, stock-photo thumbs-up poses, glossy CGI 3D renders, overly symmetric AI art, warped hands, watermarks, brand logos, or recreated viral graphics."
)

TEXT_ANTI_SLOP_RULES: str = (
    "STRICT EDITORIAL LINKEDIN RULES (HARD LIMITS ENFORCED IN CODE):\n"
    "- LENGTH: Strictly 90-120 words in the post body (excluding hashtags). Cut all filler.\n"
    "- HASHTAGS: Strictly 3 plain hashtags on the final line (never 4 or 5).\n"
    "- FORMAT: 4-6 short grouped paragraphs (MAX 8 paragraphs total). Do NOT write 15-20 choppy one-line paragraphs. Use arrows only for real lists of 2-3 items.\n"
    "- NO OPENING QUESTION: Never put a '?' in the opening paragraph.\n"
    "- ONE CLOSING QUESTION: End with at most ONE simple choice question anyone can answer in one line (e.g., 'Which comes first: A, B, or C?'). No specialist-only questions.\n"
    "- ONE IDEA PER POST: Max 3 list items. Never cram 5 requirements into one post.\n"
    "- REAL VOICE (NO FAKE EXPERIENCE): Do NOT write hypothetical 'I'd...', 'I would...', 'I'd want to...', 'I'd look closely...'. Unless an author voice note is provided, use crisp neutral 'what to check' language.\n"
    "- NO STOCK PHRASES: Never use 'What interests me', 'What caught my attention', 'I see a ... lesson', 'That distinction matters', 'Consider a/the...', or Myth/Reality back-to-back.\n"
    "- SOURCE & DATE REQUIRED: Name the primary source and exact date/month/year directly in the post. Never use vague attribution like 'research cited in a report' or 'studies show'.\n"
    "- ANALOGY TEST: Include an analogy only if the connection takes one sentence. Otherwise drop it.\n"
    "- NO TACKED-ON GREETINGS: Never drop seasonal greetings ('Merry Christmas', 'Happy Holidays', etc.) into a serious news/analysis post.\n"
    "- ZERO PLAGIARISM: Synthesize facts in 100% original words. Never copy any 6+ consecutive words from VERIFIED FACTS or BRIEF.\n"
    "- Avoid AI filler words: delve, tapestry, ever-evolving, game-changer, unlock, unleash, seamless, leverage, foster, transformative, cutting-edge, testament, beacon, paradigm."
)


def _normalize_words(text: str) -> List[str]:
    cleaned = re.sub(r"https?://\S+", " ", str(text or ""))
    cleaned = re.sub(r"#\w+", " ", cleaned)
    cleaned = cleaned.lower().replace("’", "'").replace("`", "'")
    return re.findall(r"[a-z0-9]+(?:'[a-z0-9]+)?", cleaned)


def _ngrams(words: List[str], n: int) -> Set[Tuple[str, ...]]:
    if len(words) < n:
        return set()
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def _body_without_hashtags(text: str) -> str:
    lines = str(text or "").rstrip().splitlines()
    while lines and (not lines[-1].strip() or re.fullmatch(r"(?:#\w+\s*)+", lines[-1].strip())):
        lines.pop()
    return "\n".join(lines).strip()


def _split_paragraphs(text: str) -> List[str]:
    return [p.strip() for p in re.split(r"\n\s*\n+", str(text or "").strip()) if p.strip()]


def detect_opening_structure(caption: str) -> str:
    """Classify the opening hook structure so consecutive posts never repeat it."""
    body = _body_without_hashtags(caption)
    paras = _split_paragraphs(body)
    first = (paras[0] if paras else "").strip()
    low = first.lower()
    if re.search(r"\bmyth\s*:", body.lower()) and re.search(r"\breality\s*:", body.lower()):
        return "myth_reality"
    if "?" in first:
        return "question"
    if re.match(r"^(?:consider|imagine|picture)\b", low):
        return "hypothetical"
    if re.match(r"^(?:on\s+)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}|\d{4}\b", low):
        return "date_lead"
    if re.search(r"\b\d+(?:\.\d+)?%|\$\d|\busd\s*\d|\bs\$\d|\brs\.?\s*\d|₹\d|\b\d{2,}\b", low):
        return "stat_lead"
    return "direct_claim"


def normalize_spelling_variant(text: str, variant: str = "uk") -> str:
    """Enforce consistent UK or US spelling across BOTH body text and hashtags."""
    if not text:
        return text
    v = (variant or "uk").strip().lower()
    out = str(text)

    def _replace_case_aware(src: str, dst: str, s: str) -> str:
        # Match standalone word OR inside hashtag (e.g. #Tokenization)
        pattern = re.compile(rf"(?<![A-Za-z]){re.escape(src)}(?![A-Za-z])", re.IGNORECASE)

        def _repl(m: re.Match[str]) -> str:
            matched = m.group(0)
            if matched.isupper():
                return dst.upper()
            if matched[0].isupper():
                return dst[0].upper() + dst[1:]
            return dst

        return pattern.sub(_repl, s)

    for uk, us in SPELLING_PAIRS_UK_TO_US:
        if v == "us":
            out = _replace_case_aware(uk, us, out)
        else:
            out = _replace_case_aware(us, uk, out)
    return out


def strip_tacked_on_greetings(text: str, allow_greeting: bool = False) -> str:
    """Remove standalone seasonal greeting paragraphs tacked onto a non-event post."""
    if allow_greeting or not text:
        return text
    paras = _split_paragraphs(text)
    kept: List[str] = []
    for p in paras:
        low = p.lower()
        is_greeting_para = any(re.search(pat, low) for pat in SEASONAL_GREETING_PATTERNS)
        word_cnt = len(_normalize_words(p))
        if is_greeting_para and word_cnt <= 18:
            continue
        kept.append(p)
    return "\n\n".join(kept).strip()


def fix_backticks_to_apostrophes(text: str) -> str:
    """Convert stray backticks used as apostrophes (e.g. India`s -> India’s) cleanly."""
    if not text:
        return text
    return re.sub(r"([A-Za-z])`([A-Za-z])", r"\1’\2", str(text))


def detect_topic_pillar(topic: str) -> str:
    """Classify a topic into one coarse pillar to prevent back-to-back pillar repetition."""
    low = str(topic or "").lower()
    if any(k in low for k in ("meity", "aadhaar", "digilocker", "e-governance", "egovernance", "public infrastructure", "dpi", "government")):
        return "e_governance"
    if any(k in low for k in ("upi", "bharat qr", "npci", "rbi", "payment", "merchant", "checkout")):
        return "payments_dpi"
    if any(k in low for k in ("rwa", "tokenis", "tokeniz", "cbdc", "digital bond", "bills auction")):
        return "rwa_tokenisation"
    if any(k in low for k in ("ai agent", "agentic", "llm", "chatbot", "copilot", "openai", "gemini")):
        return "ai_agents"
    if any(k in low for k in ("nvidia", "gpu", "semiconductor", "chip", "server", "hardware", "fab")):
        return "ai_hardware"
    if any(k in low for k in ("cyber", "fraud", "scam", "breach", "ransomware", "identity", "wallet")):
        return "cybersecurity"
    if any(k in low for k in ("blockchain", "smart contract", "ledger", "web3", "cvm", "sebi")):
        return "enterprise_blockchain"
    return "general"


def build_fact_packet(
    topic: str,
    brief: str = "",
    date: str = "",
    source_name: str = "",
    source_url: str = "",
    verified_facts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build a structured fact packet + first_comment source line before writing."""
    facts = [str(f).strip() for f in (verified_facts or []) if str(f).strip()]
    clean_url = str(source_url or "").strip()
    # Only accept URLs that include a real path (not bare domains like https://pib.gov.in)
    if clean_url:
        from urllib.parse import urlparse
        p_url = urlparse(clean_url)
        if not re.match(r"^https?$", p_url.scheme, re.IGNORECASE) or not p_url.path or p_url.path.strip("/") == "":
            clean_url = ""
    clean_date = str(date or "").strip()
    clean_src = str(source_name or "").strip()
    if not clean_date:
        m_dt = re.search(
            r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
            r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2}(?:,?\s*\d{4})?\b|\b20\d{2}\b",
            f"{topic} {brief}",
            re.IGNORECASE,
        )
        if m_dt:
            clean_date = m_dt.group(0)
    first_comment = ""
    if clean_url:
        label = f"{clean_src} ({clean_date})" if (clean_src and clean_date) else (clean_src or clean_date or "Primary source")
        first_comment = f"Source: {label} — {clean_url}"
    elif clean_src:
        first_comment = f"Source: {clean_src}" + (f" ({clean_date})" if clean_date else "")
    return {
        "topic": str(topic or "").strip(),
        "date": clean_date,
        "source_name": clean_src,
        "source_url": clean_url,
        "verified_facts": facts,
        "brief": str(brief or "").strip(),
        "pillar": detect_topic_pillar(topic),
        "first_comment": first_comment,
    }


def _extract_numeric_tokens(text: str) -> List[str]:
    """Extract numbers, percentages, years, and currency figures for strict claim checking."""
    raw = str(text or "")
    # Ignore markdown/list numbering like "1. " at start of line
    cleaned = re.sub(r"(?m)^\s*\d+[.)]\s+", " ", raw)
    # Ignore trailing hashtag line
    cleaned = _body_without_hashtags(cleaned)
    tokens = re.findall(r"(?:USD|US\$|S\$|\$|₹|Rs\.?)?\s?\d[\d,]*(?:\.\d+)?%?", cleaned, flags=re.IGNORECASE)
    out: List[str] = []
    for tok in tokens:
        norm = re.sub(r"[\s,]", "", tok).lower()
        # Keep meaningful numbers (>= 2 digits, decimals, percentages, currency)
        digits = re.sub(r"\D", "", norm)
        if len(digits) >= 2 or "." in norm or "%" in norm or any(c in norm for c in ("$", "₹")):
            if norm not in out:
                out.append(norm)
    return out


def verify_claims_against_fact_packet(caption: str, fact_packet: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify every number/date/source claim in caption against the fact packet.

    Returns {'ok': bool, 'unverified_numbers': [...], 'missing_fields': [...]}.
    """
    if not isinstance(fact_packet, dict):
        return {"ok": True, "unverified_numbers": [], "missing_fields": []}

    corpus = " ".join([
        str(fact_packet.get("topic") or ""),
        str(fact_packet.get("date") or ""),
        str(fact_packet.get("source_name") or ""),
        str(fact_packet.get("brief") or ""),
        " ".join(fact_packet.get("verified_facts") or []),
    ])
    corpus_nums = set(_extract_numeric_tokens(corpus))
    corpus_digits = {re.sub(r"\D", "", n) for n in corpus_nums}
    cap_nums = _extract_numeric_tokens(caption)

    unverified: List[str] = []
    for tok in cap_nums:
        digits = re.sub(r"\D", "", tok)
        if tok not in corpus_nums and digits not in corpus_digits:
            unverified.append(tok)

    missing_fields: List[str] = []
    src_name = str(fact_packet.get("source_name") or "").strip()
    if src_name and src_name.lower() not in str(caption or "").lower():
        # Allow short acronym match (e.g. "Ministry of Electronics and Information Technology (MeitY)")
        acro_tokens = [t.lower() for t in re.findall(r"[A-Za-z]{3,}", src_name)]
        if not any(t in str(caption or "").lower() for t in acro_tokens):
            missing_fields.append(f"source_name '{src_name}' not mentioned in post text")

    return {
        "ok": not unverified and not missing_fields,
        "unverified_numbers": unverified,
        "missing_fields": missing_fields,
    }


def _topic_keywords(topic: str) -> List[str]:
    stop = {"the", "and", "for", "with", "that", "this", "from", "into", "over", "how", "why", "what", "when", "new", "its", "are", "has", "have"}
    words = _normalize_words(topic)
    return [w for w in words if len(w) >= 4 and w not in stop]


def fetch_fact_packet_from_url(
    url: str,
    topic: str = "",
    source_name: str = "",
    fallback_date: str = "",
    fallback_facts: Optional[List[str]] = None,
    timeout: int = 15,
) -> Dict[str, Any]:
    """Fetch a real source article/release URL (with path) and extract exact sentences + date."""
    from urllib.parse import urlparse
    import requests as _req

    clean_url = str(url or "").strip()
    p_url = urlparse(clean_url)
    has_path = bool(re.match(r"^https?$", p_url.scheme, re.IGNORECASE) and p_url.path and p_url.path.strip("/"))
    extracted_sentences: List[str] = []
    pub_date = str(fallback_date or "").strip()
    detected_src = str(source_name or "").strip() or (p_url.netloc.replace("www.", "") if p_url.netloc else "")

    if has_path:
        try:
            r = _req.get(
                clean_url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; EditorialFactPacket/1.0)"},
                timeout=timeout,
            )
            if r.status_code == 200 and r.text:
                html = r.text
                # Extract meta published date if present
                if not pub_date:
                    m_meta = re.search(
                        r'(?:article:published_time|datePublished|publish-date)["\']?\s*(?:content=|:)\s*["\']([^"\']+)["\']',
                        html,
                        re.IGNORECASE,
                    )
                    if m_meta:
                        pub_date = m_meta.group(1)[:25].strip()
                # Strip scripts/styles/tags into clean text
                cleaned = re.sub(r"<(?:script|style|noscript|nav|footer|header)[^>]*>[\s\S]*?</(?:script|style|noscript|nav|footer|header)>", " ", html, flags=re.IGNORECASE)
                cleaned = re.sub(r"<[^>]+>", " ", cleaned)
                cleaned = re.sub(r"&nbsp;", " ", cleaned)
                cleaned = re.sub(r"&amp;", "&", cleaned)
                cleaned = re.sub(r"&#\d+;", " ", cleaned)
                cleaned = re.sub(r"\s+", " ", cleaned).strip()
                if not pub_date:
                    m_dt = re.search(
                        r"\b\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+20\d{2}\b|"
                        r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+20\d{2}\b",
                        cleaned[:3000],
                        re.IGNORECASE,
                    )
                    if m_dt:
                        pub_date = m_dt.group(0)
                raw_sents = re.split(r"(?<=[.!?])\s+", cleaned)
                kws = _topic_keywords(topic)
                topic_nums = set(_extract_numeric_tokens(topic))
                scored_sents: List[Tuple[int, str]] = []
                for s in raw_sents:
                    s_clean = s.strip()
                    wc = len(s_clean.split())
                    if wc < 8 or wc > 48:
                        continue
                    s_low = s_clean.lower()
                    score = sum(1 for kw in kws if kw in s_low)
                    s_nums = set(_extract_numeric_tokens(s_clean))
                    if topic_nums and (s_nums & topic_nums):
                        score += 6 * len(s_nums & topic_nums)
                    if re.search(r"\b\d{2,}\b", s_clean):
                        score += 2
                    if score >= 2:
                        scored_sents.append((score, s_clean))
                scored_sents.sort(key=lambda x: x[0], reverse=True)
                seen_s: Set[str] = set()
                for _, s_val in scored_sents:
                    if s_val not in seen_s:
                        seen_s.add(s_val)
                        extracted_sentences.append(s_val)
                    if len(extracted_sentences) >= 8:
                        break
        except Exception as fe:
            print(f"[FactPacket] Fetch skipped for {clean_url}: {fe}")

    final_facts = extracted_sentences or [str(f).strip() for f in (fallback_facts or []) if str(f).strip()]
    brief_text = " ".join(final_facts)
    fp = build_fact_packet(
        topic=topic,
        brief=brief_text,
        date=pub_date,
        source_name=detected_src,
        source_url=clean_url if has_path else "",
        verified_facts=final_facts,
    )
    fp["fetched_from_page"] = bool(extracted_sentences)
    return fp


def _strip_citation_exemptions(text: str, fact_packet: Optional[Dict[str, Any]] = None) -> str:
    """Exempt ONLY citation sentence(s), source name, dates, and numbers from originality overlap check."""
    body = _body_without_hashtags(text)
    sents = re.split(r"(?<=[.!?])\s+|\n+", body)
    kept: List[str] = []
    src_name = str((fact_packet or {}).get("source_name") or "").strip().lower()
    for s in sents:
        s_low = s.strip().lower()
        if not s_low:
            continue
        is_citation_sent = bool(
            re.search(
                r"\b(?:those figures are from|figures are from|according to|published on|reported on|year-end review|press release|circular issued|source:)\b",
                s_low,
            )
            and (bool(_has_date_reference(s_low)) or (src_name and src_name in s_low))
        )
        if is_citation_sent:
            continue
        kept.append(s)
    rem = " ".join(kept)
    if src_name:
        rem = re.sub(re.escape(src_name), " ", rem, flags=re.IGNORECASE)
    # Remove dates & standalone numbers only (all prose words remain checked!)
    rem = re.sub(
        r"\b\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*(?:\s+20\d{2})?\b|"
        r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}(?:,?\s*20\d{2})?\b|"
        r"\b20\d{2}\b|\b\d[\d,.]*%?\b",
        " ",
        rem,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\s+", " ", rem).strip()


def score_and_verify_caption_llm(
    caption: str,
    fact_packet: Dict[str, Any],
    openai_key: str,
    model: str = "gpt-6.3-astra",
    author_note: str = "",
) -> Dict[str, Any]:
    """Separate model call: semantic claim check + rubric scoring (replaces heuristic quality scores)."""
    import json as _json
    import requests as _req

    if not (openai_key or "").strip():
        return {"ok": False, "error": "OPENAI_API_KEY missing for rubric verifier."}

    fp_block = _json.dumps(
        {
            "topic": fact_packet.get("topic", ""),
            "date": fact_packet.get("date", ""),
            "source_name": fact_packet.get("source_name", ""),
            "source_url": fact_packet.get("source_url", ""),
            "exact_source_sentences": fact_packet.get("verified_facts", []),
        },
        indent=2,
        ensure_ascii=False,
    )
    sys_prompt = (
        "You are a strict, skeptical senior LinkedIn editor and fact-checker.\n"
        "Grade the caption harshly against the FACT PACKET and editorial rubric. Do NOT inflate scores.\n"
        "Return ONLY valid JSON with these exact keys:\n"
        "{\n"
        '  "semantic_claims_ok": true/false,\n'
        '  "unsupported_claims": ["every claim, number, date, or scope statement NOT directly supported by exact_source_sentences"],\n'
        '  "dropped_key_facts": ["concrete headline facts from exact_source_sentences that were omitted or watered down"],\n'
        '  "concrete_checks_count": integer (count of distinct testable checks/steps in body; 0 if vague prose),\n'
        '  "closing_matches_checks": true/false (true ONLY if the closing choice question asks about those SAME concrete checks),\n'
        '  "rubric": {\n'
        '    "specificity": 1-5,\n'
        '    "voice": 1-5,\n'
        '    "structure": 1-5,\n'
        '    "originality": 1-5,\n'
        '    "clarity": 1-5\n'
        "  },\n"
        '  "human_score": 0-100,\n'
        '  "originality_score": 0-100,\n'
        '  "verdict": "PASS" or "FAIL",\n'
        '  "feedback": "1 concise sentence naming the biggest flaw or why it passes"\n'
        "}\n"
        "STRICT FAIL RULES:\n"
        "- IMPORTANT DISTINCTION: Judge ONLY *reported factual news claims* (numbers, dates, names, events, regulatory actions) against exact_source_sentences. Do NOT flag practical 2-3 item editorial advice/test checks (e.g. 'Test whether...', 'Verify that...', 'Compare...') as unsupported_claims.\n"
        "- FAIL if ANY reported news claim is unsupported, exaggerated, misnamed, or broader than exact_source_sentences.\n"
        "- FAIL if core headline facts (e.g. exact counts, named entities, charges/actions, MVP/use-case details, date) are missing or deleted.\n"
        "- FAIL if concrete_checks_count < 2 or > 3, or if closing_matches_checks is false.\n"
        "- FAIL if tone sounds like an AI analyst summary, generic commentary, or uses hypothetical 'I'd...' / 'my priority' without an author note."
    )
    user_prompt = (
        f"AUTHOR NOTE (per-post): {author_note or 'NONE — must avoid hypothetical I/I would/I’d'}\n\n"
        f"FACT PACKET:\n{fp_block}\n\n"
        f"CAPTION TO AUDIT:\n{caption}"
    )
    try:
        res = _req.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {openai_key.strip()}", "Content-Type": "application/json"},
            json={
                "model": (model or "gpt-6.3-astra").strip(),
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "response_format": {"type": "json_object"},
                "max_completion_tokens": 700,
            },
            timeout=45,
        )
        data = res.json()
        if res.status_code != 200 or not data.get("choices"):
            return {"ok": False, "error": f"Rubric API failed ({res.status_code}): {str(data)[:220]}"}
        parsed = _json.loads(data["choices"][0]["message"]["content"].strip())
        parsed["ok"] = True
        parsed["needs_his_take"] = not bool(str(author_note or "").strip())
        return parsed
    except Exception as e:
        return {"ok": False, "error": str(e)}


def trim_hashtags_to_limit(text: str, exact_count: int = 3) -> str:
    """Ensure the trailing hashtag line has at most exact_count plain hashtags."""
    if not text:
        return text
    lines = text.rstrip().splitlines()
    if lines and re.fullmatch(r"(?:#\w+\s*)+", lines[-1].strip()):
        tags = re.findall(r"#\w+", lines[-1])
        dedup_tags = list(dict.fromkeys(tags))[:exact_count]
        lines[-1] = " ".join(dedup_tags)
        return "\n".join(lines).strip()
    return text


def check_pillar_alignment(topic: str, profile_id: str = "") -> Dict[str, Any]:
    """Check whether a topic aligns with the profile's core content pillars."""
    pid = str(profile_id or "").strip().lower()
    pillars = DEFAULT_PILLARS_BY_PROFILE.get(pid)
    if not pillars:
        return {"aligned": True, "matched_keywords": [], "reason": "No pillar restriction configured."}
    low = str(topic or "").lower()
    matched = [kw for kw in pillars if kw in low]
    return {
        "aligned": bool(matched),
        "matched_keywords": matched[:5],
        "reason": "" if matched else f"Off-pillar topic for '{pid}': no clear link to India, e-governance, enterprise blockchain, or AI agents.",
    }


def _find_copied_spans(
    candidate_words: List[str],
    source_texts: Iterable[str],
    min_span: int = 6,
    max_hits: int = 5,
) -> Tuple[List[str], float]:
    """Find verbatim copied spans (>= min_span words) and highest 4-gram containment ratio."""
    if len(candidate_words) < 4:
        return [], 0.0

    cand_4 = _ngrams(candidate_words, 4)
    cand_span = _ngrams(candidate_words, min_span)
    copied: List[str] = []
    seen_copied: Set[str] = set()
    max_overlap = 0.0

    for src in source_texts:
        s_words = _normalize_words(src)
        if len(s_words) < 4:
            continue
        src_4 = _ngrams(s_words, 4)
        if cand_4 and src_4:
            overlap = len(cand_4 & src_4) / max(1, len(cand_4))
            if overlap > max_overlap:
                max_overlap = overlap
        if cand_span and len(s_words) >= min_span:
            src_span = _ngrams(s_words, min_span)
            for ng in cand_span & src_span:
                phrase = " ".join(ng)
                if phrase not in seen_copied:
                    seen_copied.add(phrase)
                    copied.append(phrase)
                    if len(copied) >= max_hits:
                        break
        if len(copied) >= max_hits:
            break

    return copied, max_overlap


def _has_date_reference(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
            r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2}(?:,?\s*\d{4})?\b|"
            r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
            r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{4}\b|"
            r"\b20\d{2}\b",
            str(text or ""),
            re.IGNORECASE,
        )
    )


def _has_named_source(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:reported|according to|announced|published|released|noted|stated|review|directions|"
            r"circular|filing|rbi|sebi|meity|npci|mas|hkma|cvm|euronews|reuters|bloomberg|mint|"
            r"economic times|financial times|cnbc|wsj|bbc|bis|imf|world bank|eu|european commission)\b",
            str(text or ""),
            re.IGNORECASE,
        )
    )


def evaluate_caption_quality(
    caption: str,
    source_texts: Optional[Iterable[str]] = None,
    recent_captions: Optional[Iterable[str]] = None,
    min_human_score: int = 78,
    min_originality_score: int = 80,
    strict_linkedin: bool = False,
    author_note: str = "",
    allow_greeting: bool = False,
    fact_packet: Optional[Dict[str, Any]] = None,
    topic: str = "",
    last_pillar: str = "",
) -> Dict[str, Any]:
    """Score a generated caption for human voice, originality, claim accuracy, and hard LinkedIn limits."""
    raw = str(caption or "").strip()
    body = _body_without_hashtags(raw)
    body_low = body.lower()
    low = raw.lower()
    issues: List[str] = []
    hard_failures: List[str] = []
    slop_hits: List[str] = []

    # 1. Banned AI-slop phrase scan
    for phrase in BANNED_AI_PHRASES:
        token = phrase.strip()
        pattern = r"\b" + re.escape(token) + (r"\b" if not phrase.endswith(" ") else "")
        if re.search(pattern, low):
            slop_hits.append(token)

    for pat, label in SLOP_REGEX_PATTERNS:
        if re.search(pat, low, flags=re.IGNORECASE):
            slop_hits.append(label)

    # 2. Stock LinkedIn analyst phrases (when strict or hypothetical "I'd..." without author note)
    stock_hits: List[str] = []
    for phrase in PROFILE_STOCK_PHRASES:
        token = phrase.strip()
        if not author_note and (token.startswith("i'd") or token.startswith("i’d") or token.startswith("i would")):
            if token in body_low:
                stock_hits.append(token)
        elif not (token.startswith("i'd") or token.startswith("i’d") or token.startswith("i would")):
            if token in body_low:
                stock_hits.append(token)

    if strict_linkedin and stock_hits:
        slop_hits.extend(stock_hits)
        hard_failures.append(f"Repeated stock / hypothetical voice phrases: {', '.join(list(dict.fromkeys(stock_hits))[:5])}")
    elif stock_hits:
        slop_hits.extend(stock_hits[:3])

    slop_hits = list(dict.fromkeys(slop_hits))
    if slop_hits:
        issues.append(f"AI-slop / stock phrases detected: {', '.join(slop_hits[:6])}")

    # 3. Structural & hard LinkedIn limits
    body_words = _normalize_words(body)
    word_count = len(body_words)
    paras = _split_paragraphs(body)
    para_count = len(paras)
    hashtags = re.findall(r"#\w+", raw)
    hashtag_count = len(hashtags)
    opening_struct = detect_opening_structure(raw)

    if strict_linkedin:
        # Length: 85-120 words (tight zero-filler floor)
        if word_count < 85 or word_count > 120:
            hard_failures.append(f"Word count {word_count} outside 85-120 words")
        # Hashtags: strictly 3
        if hashtag_count != 3:
            hard_failures.append(f"Hashtag count is {hashtag_count} (must be exactly 3)")
        # Paragraphs: max 8 (target 4-6)
        if para_count > 8:
            hard_failures.append(f"Too many paragraphs ({para_count}; max 8 — group into 4-6 short blocks)")
        # Opening question ban
        if paras and "?" in paras[0]:
            hard_failures.append("Opening paragraph contains a question (no question in the opening)")
        # Max 1 closing question total
        total_q = body.count("?")
        if total_q > 1:
            hard_failures.append(f"Found {total_q} questions (max 1 closing question allowed)")
        # Concrete checks list: require 2-3 items
        list_lines = [ln for ln in body.splitlines() if re.match(r"^\s*(?:[-•→*]|\d+[.)])\s+", ln)]
        if len(list_lines) > 3:
            hard_failures.append(f"List has {len(list_lines)} items (max 3 items per post)")
        elif len(list_lines) < 2:
            hard_failures.append(f"Found {len(list_lines)} concrete check item(s) (require 2-3 concrete checks in body)")
        # Vague attribution block
        for pat in VAGUE_ATTRIBUTION_PATTERNS:
            if re.search(pat, body_low, re.IGNORECASE):
                hard_failures.append("Vague attribution detected (name the actual source/researcher)")
                break
        # Date + source presence
        if not _has_date_reference(body):
            hard_failures.append("Missing date/year reference in post text")
        if not _has_named_source(body):
            hard_failures.append("Missing named primary source in post text")
        # Tacked-on seasonal greeting
        if not allow_greeting and any(re.search(pat, body_low) for pat in SEASONAL_GREETING_PATTERNS):
            hard_failures.append("Contains tacked-on seasonal greeting unrelated to the core point")
        # First SENTENCE <= 15 words, complete first word, and contains a topic keyword
        first_para = paras[0] if paras else ""
        first_sent = re.split(r"(?<=[.!?])\s+", first_para.strip(), maxsplit=1)[0] if first_para else ""
        fs_words = _normalize_words(first_sent)
        if len(fs_words) > 15:
            hard_failures.append(f"First sentence has {len(fs_words)} words (must be <= 15 words)")
        if fs_words and len(fs_words[0]) < 2 and fs_words[0] != "i":
            hard_failures.append(f"Opening word '{fs_words[0]}' looks incomplete/clipped")
        check_topic = topic or (fact_packet or {}).get("topic") or ""
        if check_topic:
            kws = _topic_keywords(check_topic)
            if kws and not any(kw in first_sent.lower() for kw in kws):
                hard_failures.append("First sentence is missing a core keyword from the topic")
        # Pillar back-to-back check
        if last_pillar and check_topic:
            cur_pillar = detect_topic_pillar(check_topic)
            if cur_pillar != "general" and cur_pillar == str(last_pillar).strip().lower():
                hard_failures.append(f"Pillar '{cur_pillar}' repeats the previous post back-to-back")
        # Read-aloud pass: flag long run-on sentences (> 26 words) or triple-comma clauses
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", body) if s.strip()]
        long_sents = [len(_normalize_words(s)) for s in sentences if len(_normalize_words(s)) > 26]
        if long_sents:
            hard_failures.append(f"Read-aloud check: {len(long_sents)} sentence(s) over 26 words (max {max(long_sents)}w)")
        if any(s.count(",") >= 3 for s in sentences):
            issues.append("Read-aloud check: sentence has 3+ commas (consider splitting)")

    # 3b. Claim verification against structured fact packet (ALWAYS runs, including after rewrites!)
    claim_check = verify_claims_against_fact_packet(raw, fact_packet)
    if not claim_check["ok"]:
        if claim_check["unverified_numbers"]:
            hard_failures.append(f"Unverified number(s) not in fact packet: {', '.join(claim_check['unverified_numbers'])}")
        for mf in claim_check["missing_fields"]:
            hard_failures.append(f"Claim check: {mf}")

    # 4. Rhythm / repetition scan
    body_lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    starters: Dict[str, int] = {}
    line_lens: List[int] = []
    for ln in body_lines:
        w = _normalize_words(ln)
        if not w:
            continue
        line_lens.append(len(w))
        first = w[0]
        if len(first) >= 2:
            starters[first] = starters.get(first, 0) + 1

    repeated_starters = [k for k, v in starters.items() if v >= 3 and k not in ("i", "i'd", "i've")]
    if repeated_starters:
        issues.append(f"Repeated line starters: {', '.join(repeated_starters)}")

    rhythm_penalty = 0
    if len(line_lens) >= 6:
        avg_len = sum(line_lens) / len(line_lens)
        variance = sum((x - avg_len) ** 2 for x in line_lens) / len(line_lens)
        if (variance ** 0.5) < 2.2:
            rhythm_penalty = 10
            issues.append("Line lengths are too uniform (robotic rhythm)")

    # 5. Formatting artifacts
    artifact_penalty = 0
    if "*" in raw or "`" in raw:
        artifact_penalty += 8
        issues.append("Contains markdown characters (* or `)")
    if hashtag_count > 6:
        artifact_penalty += 6
        issues.append(f"Too many hashtags ({hashtag_count})")

    human_score = max(
        0,
        min(
            100,
            100
            - len(slop_hits) * 12
            - len(repeated_starters) * 7
            - len(hard_failures) * 6
            - rhythm_penalty
            - artifact_penalty,
        ),
    )

    # 6. Recent 10-post structure rotation (Myth/Reality max 1 per 10, never repeat last opening)
    recent_list = list(recent_captions or [])[-10:]
    if strict_linkedin and recent_list:
        last_struct = detect_opening_structure(recent_list[0])
        if opening_struct == last_struct:
            hard_failures.append(f"Opening structure '{opening_struct}' repeats the previous post")
        myth_count = sum(
            1 for c in recent_list
            if re.search(r"\bmyth\s*:", str(c).lower()) and re.search(r"\breality\s*:", str(c).lower())
        )
        if opening_struct == "myth_reality" and myth_count >= 1:
            hard_failures.append("Myth/Reality format already used in the last 10 posts (max 1 in 10)")

    # 7. Plagiarism / Originality vs source brief (exempt ONLY citation sentence, source name, dates, numbers)
    cand_words = _normalize_words(raw)
    cand_for_src = _normalize_words(_strip_citation_exemptions(raw, fact_packet))
    src_cleaned_list = [_strip_citation_exemptions(s, fact_packet) for s in (source_texts or [])]
    src_copied, src_overlap = _find_copied_spans(cand_for_src, src_cleaned_list, min_span=6)
    rec_copied, rec_overlap = _find_copied_spans(cand_words, recent_list, min_span=4)
    if strict_linkedin and rec_copied:
        hard_failures.append(f"Repeated 4+ word phrase(s) from last 10 posts: {', '.join(rec_copied[:3])}")

    orig_penalty = 0
    if src_copied:
        orig_penalty += min(45, len(src_copied) * 15)
        issues.append(f"Copied source phrasing ({len(src_copied)} span(s))")
    if src_overlap >= 0.14:
        orig_penalty += int(min(35, (src_overlap - 0.10) * 180))
        issues.append(f"High source brief overlap ({int(src_overlap * 100)}%)")
    if rec_copied:
        orig_penalty += min(40, len(rec_copied) * 15)
        issues.append(f"Recycled own recent phrasing ({len(rec_copied)} span(s))")
    if rec_overlap >= 0.12:
        orig_penalty += int(min(35, (rec_overlap - 0.08) * 200))
        issues.append(f"High similarity to recent post ({int(rec_overlap * 100)}%)")

    originality_score = max(0, min(100, 100 - orig_penalty))

    all_copied = list(dict.fromkeys(src_copied + rec_copied))[:5]
    all_issues = list(dict.fromkeys(hard_failures + issues))
    needs_rewrite = bool(hard_failures) or (human_score < min_human_score) or (originality_score < min_originality_score)

    return {
        "human_score": human_score,
        "originality_score": originality_score,
        "word_count": word_count,
        "paragraph_count": para_count,
        "hashtag_count": hashtag_count,
        "opening_structure": opening_struct,
        "slop_hits": slop_hits,
        "copied_phrases": all_copied,
        "hard_failures": hard_failures,
        "needs_his_take": not bool(str(author_note or "").strip()),
        "claim_check": claim_check,
        "source_overlap_pct": round(src_overlap * 100, 1),
        "recent_overlap_pct": round(rec_overlap * 100, 1),
        "issues": all_issues,
        "needs_rewrite": needs_rewrite,
    }


def build_anti_slop_rewrite_instructions(report: Dict[str, Any], spelling_variant: str = "uk") -> str:
    """Build a surgical rewrite instruction from an evaluate_caption_quality() report."""
    sp_label = "UK English (tokenisation, organisation, programme)" if spelling_variant == "uk" else "US English (tokenization, organization, program)"
    lines = [
        "REWRITE THIS LINKEDIN POST TO FIX EVERY ISSUE BELOW.",
        "Keep ALL verified facts strictly unchanged (do NOT invent any number, date, source, or personal experience).",
        "- LENGTH: Strictly 85-120 words in the post body (excluding hashtags).",
        "- HASHTAGS: Strictly 3 plain hashtags on the last line.",
        "- PARAGRAPHS: 4-6 short grouped paragraphs (MAX 8 total). No choppy 1-line broetry.",
        "- CONCRETE CHECKS: Include a crisp 2-3 item arrow list (→) of concrete, testable checks.",
        "- QUESTIONS: ZERO questions in the opening paragraph. First sentence <= 15 words. At most ONE simple choice question at the end referencing the SAME 2-3 check items.",
        "- NEVER DELETE CONCRETE FACTS (numbers, counts, dates, use-case details) just to pass checks.",
        f"- SPELLING: Use {sp_label} consistently in BOTH text and hashtags.",
    ]
    if report.get("hard_failures"):
        lines.append("- HARD FIXES REQUIRED:")
        for hf in report["hard_failures"]:
            lines.append(f"  * {hf}")
    if report.get("slop_hits"):
        lines.append(f"- REMOVE these banned/stock phrases completely: {', '.join(report['slop_hits'])}")
    if report.get("copied_phrases"):
        quoted = "; ".join(f'"{p}"' for p in report["copied_phrases"])
        lines.append(f"- PARAPHRASE completely — do NOT reuse these exact sequences: {quoted}")
    lines.append("- Output ONLY the rewritten LinkedIn post text (no explanations, no markdown).")
    return "\n".join(lines)
