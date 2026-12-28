"""Anti-AI-Slop, Humanization, and Local Zero-Plagiarism Checker.

Zero external dependencies, zero API cost:
- Detects banned AI clichés, broetry templates, fake engagement closers, and robotic rhythm.
- Measures verbatim n-gram overlap against BOTH the source brief/verified facts AND the
  profile's recent published captions (preventing copied news copy or self-plagiarism).
- Generates surgical rewrite instructions when a draft scores below threshold.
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

SLOP_REGEX_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"\bit(?:'s| is| isn't| is not) not just\b.{1,50}\bit(?:'s| is)\b", "not-just-X-its-Y template"),
    (r"\bnot about\b.{1,45}\bit(?:'s| is) about\b", "not-about-X-its-about-Y template"),
    (r"\bstop\s+\w+ing\.\s*start\s+\w+ing\b", "Stop X / Start Y cliché"),
    (r"(?:^|\n)\s*(?:agree\?|thoughts\?|repost if you\b|comment below\b|drop a comment\b)", "generic engagement bait closer"),
)

ANTI_AI_SLOP_VISUAL_RULES: str = (
    "ANTI-AI-SLOP VISUAL RULES (MANDATORY):\n"
    "- Style: authentic editorial documentary photography shot on a 35mm or 50mm lens, natural daylight or warm practical office/street lighting, subtle film grain, real architectural textures, candid unposed feel, generous clean negative space.\n"
    "- STRICTLY FORBIDDEN: glowing brains, floating holograms, neon cyan/purple cyberpunk lighting, glowing circuit boards, futuristic glass orbs, robotic handshakes, lens flares, stock-photo thumbs-up poses, glossy CGI 3D renders, overly symmetric AI art, warped hands, watermarks, brand logos, or recreated viral graphics."
)

TEXT_ANTI_SLOP_RULES: str = (
    "HUMAN VOICE & ZERO-PLAGIARISM RULES (MANDATORY):\n"
    "- Write like a sharp, grounded human practitioner — NOT a marketing brochure or AI assistant.\n"
    "- Synthesize facts in 100% original wording. NEVER copy any 6+ consecutive words from VERIFIED FACTS, BRIEF, or source headlines.\n"
    "- Vary sentence length naturally: mix short blunt observations (4-8 words) with fuller analytical sentences (14-22 words).\n"
    "- Prefer concrete nouns and plain verbs over corporate adjectives. Never start 3+ lines with the same word.\n"
    "- Avoid contrast clichés ('It's not just X, it's Y'), broetry closers ('Let that sink in', 'Read that again'), and engagement bait ('Agree?', 'Thoughts?').\n"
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


def evaluate_caption_quality(
    caption: str,
    source_texts: Optional[Iterable[str]] = None,
    recent_captions: Optional[Iterable[str]] = None,
    min_human_score: int = 78,
    min_originality_score: int = 80,
) -> Dict[str, Any]:
    """Score a generated caption for human feel (anti-slop) and originality (anti-plagiarism)."""
    raw = str(caption or "").strip()
    low = raw.lower()
    issues: List[str] = []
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

    slop_hits = list(dict.fromkeys(slop_hits))
    if slop_hits:
        issues.append(f"AI-slop phrases detected: {', '.join(slop_hits[:6])}")

    # 2. Rhythm / repetition scan (non-hashtag body lines)
    body_lines = [
        ln.strip() for ln in raw.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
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
        std_dev = variance ** 0.5
        if std_dev < 2.2:
            rhythm_penalty = 10
            issues.append("Line lengths are too uniform (robotic rhythm)")

    # 3. Formatting artifacts
    hashtag_count = len(re.findall(r"#\w+", raw))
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
            - rhythm_penalty
            - artifact_penalty,
        ),
    )

    # 4. Plagiarism / Originality vs source brief & recent profile captions
    cand_words = _normalize_words(raw)
    src_copied, src_overlap = _find_copied_spans(cand_words, source_texts or [], min_span=6)
    rec_copied, rec_overlap = _find_copied_spans(cand_words, recent_captions or [], min_span=6)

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
    needs_rewrite = (human_score < min_human_score) or (originality_score < min_originality_score)

    return {
        "human_score": human_score,
        "originality_score": originality_score,
        "slop_hits": slop_hits,
        "copied_phrases": all_copied,
        "source_overlap_pct": round(src_overlap * 100, 1),
        "recent_overlap_pct": round(rec_overlap * 100, 1),
        "issues": issues,
        "needs_rewrite": needs_rewrite,
    }


def build_anti_slop_rewrite_instructions(report: Dict[str, Any]) -> str:
    """Build a targeted rewrite instruction from an evaluate_caption_quality() report."""
    lines = [
        "REWRITE THIS LINKEDIN POST SO IT READS 100% HUMAN AND 100% ORIGINAL.",
        "Keep ALL verified facts strictly unchanged (do NOT invent any number, date, or claim).",
    ]
    if report.get("slop_hits"):
        lines.append(f"- REMOVE these AI-slop phrases completely: {', '.join(report['slop_hits'])}")
    if report.get("copied_phrases"):
        quoted = "; ".join(f'"{p}"' for p in report["copied_phrases"])
        lines.append(f"- PARAPHRASE completely — do NOT reuse these exact word sequences: {quoted}")
    if any("uniform" in i.lower() for i in (report.get("issues") or [])):
        lines.append("- Vary sentence lengths naturally (mix crisp 4-7 word lines with normal 15-20 word thoughts).")
    if any("starter" in i.lower() for i in (report.get("issues") or [])):
        lines.append("- Vary how consecutive lines open so it doesn't sound repetitive.")
    lines.append("- Keep total length 900-1,300 characters, plain text, 3-4 plain hashtags on the last line.")
    lines.append("- Output ONLY the rewritten LinkedIn post text (no explanations, no markdown).")
    return "\n".join(lines)
