"""Hybrid AI Cover + Auto-Themed Carousel Engine (PDF for LinkedIn, 4:5 PNGs for Instagram).

Works on both Windows and Linux (Docker / AWS EC2) by resolving system fonts automatically.
Generates ONE text-free AI cover background photo, extracts its dominant color palette, and
renders all 5 slides + merged PDF + preview strip with crisp Pillow typography.
"""

from __future__ import annotations

import base64
import colorsys
from io import BytesIO
import json
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple, Union

import requests
# pyrefly: ignore[missing-import]
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont

from human_quality import ANTI_AI_SLOP_VISUAL_RULES, TEXT_ANTI_SLOP_RULES

W, H = 1080, 1350
OPENAI_CHAT_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_IMAGE_URL = "https://api.openai.com/v1/images/generations"

_FONT_CANDIDATES = {
    "serif_bold": [
        r"C:\Windows\Fonts\georgiab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf",
    ],
    "serif_italic": [
        r"C:\Windows\Fonts\georgiai.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Italic.ttf",
    ],
    "sans": [
        r"C:\Windows\Fonts\segoeui.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ],
    "sans_bold": [
        r"C:\Windows\Fonts\segoeuib.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ],
    "display": [
        r"C:\Windows\Fonts\bahnschrift.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ],
    "mono_bold": [
        r"C:\Windows\Fonts\consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    ],
}


def _load_font(kind: str, size: int) -> Union[ImageFont.FreeTypeFont, ImageFont.ImageFont]:
    for path in _FONT_CANDIDATES.get(kind, []):
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


def _safe_profile_id(profile_id: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "", str(profile_id or "default").strip().lower()) or "default"


def _wrap_text(draw: ImageDraw.ImageDraw, text: str, fnt: Union[ImageFont.FreeTypeFont, ImageFont.ImageFont], max_width: int) -> List[str]:
    words = str(text or "").split()
    lines: List[str] = []
    cur = ""
    for w in words:
        test = f"{cur} {w}".strip()
        if draw.textbbox((0, 0), test, font=fnt)[2] <= max_width:
            cur = test
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def _draw_multiline(
    draw: ImageDraw.ImageDraw,
    xy: Tuple[int, int],
    text: str,
    fnt: Union[ImageFont.FreeTypeFont, ImageFont.ImageFont],
    fill: Tuple[int, int, int],
    max_width: int,
    line_gap: int = 14,
) -> int:
    x, y = xy
    for line in _wrap_text(draw, text, fnt, max_width):
        draw.text((x, y), line, font=fnt, fill=fill)
        bb = draw.textbbox((x, y), line, font=fnt)
        y += max(1, int(bb[3] - bb[1])) + line_gap
    return int(y)


def _add_logo(im: Image.Image, logo_path: Optional[str], x: int, y: int, size: int = 44, dark_bg: bool = False) -> None:
    if not logo_path or not os.path.exists(logo_path):
        return
    try:
        logo = Image.open(logo_path).convert("RGBA")
        logo.thumbnail((size, size), Image.Resampling.LANCZOS)
        if dark_bg:
            d = ImageDraw.Draw(im)
            pad = 10
            d.rounded_rectangle(
                [x, y, x + logo.width + pad * 2, y + logo.height + pad * 2],
                radius=12,
                fill=(250, 248, 244, 255),
            )
            im.paste(logo, (x + pad, y + pad), logo)
        else:
            im.paste(logo, (x, y), logo)
    except Exception:
        pass


def _draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    bg: Tuple[int, int, int],
    fg: Tuple[int, int, int],
    pad_x: int = 22,
    pad_y: int = 10,
    fnt_size: int = 20,
) -> None:
    fnt = _load_font("mono_bold", fnt_size)
    label = str(text or "").strip().upper()[:38]
    bb = draw.textbbox((0, 0), label, font=fnt)
    tw, th = bb[2] - bb[0], bb[3] - bb[1]
    draw.rounded_rectangle([x, y, x + tw + pad_x * 2, y + th + pad_y * 2 + 4], radius=999, fill=bg)
    draw.text((x + pad_x, y + pad_y), label, font=fnt, fill=fg)


def _draw_footer(draw: ImageDraw.ImageDraw, num: int, total: int, label: str, theme: Dict[str, Any], dark: bool = False) -> None:
    fg = (182, 192, 202) if dark else (90, 98, 108)
    ac = theme["accent"] if dark else theme["accent_deep"]
    line = (60, 74, 84) if dark else (216, 222, 228)
    draw.line([(80, H - 110), (W - 80, H - 110)], fill=line, width=2)
    draw.text((80, H - 82), (label or "INSIGHTS")[:28].upper(), font=_load_font("mono_bold", 20), fill=fg)
    bw = 180
    bx = W // 2 - bw // 2
    draw.rounded_rectangle([bx, H - 74, bx + bw, H - 66], radius=4, fill=line)
    draw.rounded_rectangle([bx, H - 74, bx + max(10, int(bw * (num / total))), H - 66], radius=4, fill=ac)
    nt = f"{num:02d}/{total:02d}"
    nw = draw.textbbox((0, 0), nt, font=_load_font("mono_bold", 20))[2]
    draw.text((W - 80 - nw, H - 82), nt, font=_load_font("mono_bold", 20), fill=ac)


def extract_accent_theme(img: Image.Image) -> Dict[str, Tuple[int, int, int]]:
    """Derive a cohesive accent + dark/light palette straight from the AI cover image."""
    small = img.convert("RGB").resize((120, 120))
    raw_pixels: Any = small.get_flattened_data() if hasattr(small, "get_flattened_data") else small.getdata()
    best_sat = -1.0
    accent_rgb: Tuple[int, int, int] = (45, 180, 160)
    for px in list(raw_pixels)[::3]:
        r, g, b = int(px[0]), int(px[1]), int(px[2])
        _, s, v = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)
        if 0.35 < v < 0.92 and s > best_sat:
            best_sat = s
            accent_rgb = (r, g, b)

    ah, asat, _ = colorsys.rgb_to_hsv(accent_rgb[0] / 255.0, accent_rgb[1] / 255.0, accent_rgb[2] / 255.0)
    sat_clamped = min(0.82, max(0.48, asat))

    def to_rgb(h: float, s: float, v: float) -> Tuple[int, int, int]:
        rf, gf, bf = colorsys.hsv_to_rgb(h, s, v)
        return (int(rf * 255), int(gf * 255), int(bf * 255))

    return {
        "accent": to_rgb(ah, sat_clamped, 0.92),
        "accent_deep": to_rgb(ah, sat_clamped, 0.56),
        "dark_bg": to_rgb(ah, 0.44, 0.11),
        "dark_card": to_rgb(ah, 0.38, 0.17),
        "light_bg": to_rgb(ah, 0.06, 0.97),
        "tint_pill": to_rgb(ah, 0.16, 0.93),
    }


def _procedural_fallback_bg() -> Image.Image:
    """Clean procedural gradient fallback when no AI cover image is requested or API fails."""
    im = Image.new("RGB", (W, H), (14, 24, 34))
    d = ImageDraw.Draw(im)
    for y in range(H):
        t = y / H
        col = (int(12 + 20 * t), int(26 + 32 * t), int(38 + 26 * (1 - t)))
        d.line([(0, y), (W, y)], fill=col)
    for gx in range(0, W, 90):
        d.line([(gx, 0), (gx, H)], fill=(26, 46, 56), width=1)
    for gy in range(0, H, 90):
        d.line([(0, gy), (W, gy)], fill=(26, 46, 56), width=1)
    return im


def _fit_cover(img: Image.Image) -> Image.Image:
    rgb = img.convert("RGB")
    scale = max(W / rgb.width, H / rgb.height)
    resized = rgb.resize((int(rgb.width * scale), int(rgb.height * scale)), Image.Resampling.LANCZOS)
    left = (resized.width - W) // 2
    top = (resized.height - H) // 2
    return resized.crop((left, top, left + W, top + H))


def generate_carousel_outline(
    topic: str,
    brief: str,
    openai_key: str,
    model: str = "gpt-6.3-astra",
    profile_name: str = "",
) -> Dict[str, Any]:
    """Ask LLM for a crisp, strictly fact-grounded 5-slide carousel JSON outline."""
    if not (openai_key or "").strip():
        raise ValueError("OPENAI_API_KEY is required to generate a carousel outline.")

    system = (
        "You are a senior LinkedIn & Instagram editorial designer creating a 5-slide executive carousel.\n"
        "HARD FACTUAL RULES:\n"
        "- ONLY state facts, numbers, dates, and claims explicitly present in TOPIC or BRIEF.\n"
        "- NEVER invent statistics, percentages, fake quotes, partnerships, or product launches.\n"
        "- Keep copy crisp, punchy, scannable, and executive-grade. Plain ASCII punctuation only (no arrows -> or emojis).\n"
        f"{TEXT_ANTI_SLOP_RULES}\n"
        "- Return ONLY valid JSON matching the exact schema requested."
    )
    user = (
        f"Author/Profile: {profile_name or 'Executive Leader'}\n"
        f"Topic: {topic}\n"
        f"Verified Brief: {(brief or 'None — stay strictly conceptual, do not invent numbers.')[:1800]}\n\n"
        "Return ONLY this JSON object (STRICT SHORT COPY — mobile-first visual carousel, NOT a document):\n"
        "{\n"
        '  "footer_label": "SHORT 2-WORD CATEGORY",\n'
        '  "cover": {\n'
        '    "badge": "CATEGORY · GUIDE",\n'
        '    "title": "Punchy 4-5 word headline",\n'
        '    "subtitle": "Crisp 8-12 word hook"\n'
        '  },\n'
        '  "slide_2": {\n'
        '    "badge": "01 · THE SHIFT",\n'
        '    "title": "4-6 word bold headline",\n'
        '    "lead": "10-14 word punchy insight",\n'
        '    "card_label": "BOTTOM LINE",\n'
        '    "card_text": "8-12 word sharp takeaway",\n'
        '    "quote": "7-11 word memorable line"\n'
        '  },\n'
        '  "slide_3": {\n'
        '    "badge": "02 · 3 PILLARS",\n'
        '    "title": "3-5 word headline",\n'
        '    "items": [\n'
        '      {"title": "2-3 word title", "desc": "6-9 word crisp line"},\n'
        '      {"title": "2-3 word title", "desc": "6-9 word crisp line"},\n'
        '      {"title": "2-3 word title", "desc": "6-9 word crisp line"}\n'
        '    ]\n'
        '  },\n'
        '  "slide_4": {\n'
        '    "badge": "03 · SHIFT",\n'
        '    "title": "3-5 word headline",\n'
        '    "pairs": [\n'
        '      {"before": "2-4 words", "after": "2-4 words"},\n'
        '      {"before": "2-4 words", "after": "2-4 words"},\n'
        '      {"before": "2-4 words", "after": "2-4 words"},\n'
        '      {"before": "2-4 words", "after": "2-4 words"}\n'
        '    ]\n'
        '  },\n'
        '  "slide_5": {\n'
        '    "badge": "YOUR TAKE",\n'
        '    "question": "Sharp 7-11 word closing question?",\n'
        '    "note": "Short 5-8 word prompt"\n'
        '  },\n'
        '  "cover_photo_prompt": "One sentence describing an atmospheric, text-free, topic-matched executive architectural photograph for the cover background. Strictly NO text, NO letters, NO logos, NO faces."\n'
        "}"
    )

    headers = {"Authorization": f"Bearer {openai_key.strip()}", "Content-Type": "application/json"}
    payload = {
        "model": (model or "gpt-6.3-astra").strip(),
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "response_format": {"type": "json_object"},
        "max_completion_tokens": 1100,
    }
    res = requests.post(OPENAI_CHAT_URL, headers=headers, json=payload, timeout=60)
    data = res.json()
    if res.status_code != 200 or not data.get("choices"):
        raise RuntimeError(f"Carousel outline failed ({res.status_code}): {str(data)[:300]}")
    raw = data["choices"][0]["message"]["content"].strip()
    return json.loads(raw)


def generate_cover_photo(
    cover_prompt: str,
    openai_key: str,
    image_model: str = "gpt-image-2.6-sunburst",
    quality: str = "medium",
) -> Tuple[Image.Image, bool]:
    """Generate ONE text-free AI cover background photo. Returns (image, used_ai)."""
    if not (openai_key or "").strip():
        return _procedural_fallback_bg(), False

    safe_quality = quality if quality in ("low", "medium", "high") else "medium"
    full_prompt = (
        f"{(cover_prompt or 'Modern architectural glass atrium in natural morning light').strip()} "
        f"{ANTI_AI_SLOP_VISUAL_RULES} "
        "NO text, NO letters, NO numbers, NO logos, NO watermarks, NO human portraits."
    )
    headers = {"Authorization": f"Bearer {openai_key.strip()}", "Content-Type": "application/json"}
    payload = {
        "model": (image_model or "gpt-image-2.6-sunburst").strip(),
        "prompt": full_prompt,
        "size": "1024x1024",
        "quality": safe_quality,
        "n": 1,
    }
    try:
        res = requests.post(OPENAI_IMAGE_URL, headers=headers, json=payload, timeout=90)
        data = res.json()
        if res.status_code == 200 and data.get("data"):
            item = data["data"][0]
            if item.get("b64_json"):
                raw = base64.b64decode(item["b64_json"])
                return _fit_cover(Image.open(BytesIO(raw))), True
    except Exception as e:
        print(f"[Carousel] Cover photo fallback triggered: {e}")
    return _procedural_fallback_bg(), False


def _crop_photo_band(img: Image.Image, target_w: int, target_h: int, focus_y: float = 0.35) -> Image.Image:
    """Crop a crisp zoomed region from the AI cover photo for split editorial slides."""
    rgb = img.convert("RGB")
    scale = max(target_w / rgb.width, target_h / rgb.height) * 1.18
    resized = rgb.resize((int(rgb.width * scale), int(rgb.height * scale)), Image.Resampling.LANCZOS)
    left = max(0, (resized.width - target_w) // 2)
    max_top = max(0, resized.height - target_h)
    top = int(max_top * max(0.0, min(1.0, focus_y)))
    cropped = resized.crop((left, top, left + target_w, top + target_h))
    return ImageEnhance.Contrast(cropped).enhance(1.08)


def _blurred_photo_bg(img: Image.Image, tint_rgb: Tuple[int, int, int], tint_alpha: int = 200, blur_radius: int = 26) -> Image.Image:
    """Reuse the AI cover photo as a moody, textured background with zero extra API cost."""
    base = _fit_cover(img).filter(ImageFilter.GaussianBlur(radius=blur_radius)).convert("RGBA")
    tint = Image.new("RGBA", (W, H), (tint_rgb[0], tint_rgb[1], tint_rgb[2], tint_alpha))
    return Image.alpha_composite(base, tint).convert("RGB")


def _draw_progress_bar(d: ImageDraw.ImageDraw, slide_num: int, total: int, accent: Tuple[int, int, int], track: Tuple[int, int, int]) -> None:
    """Sleek minimalist slide progress indicator along the top edge."""
    bar_h = 8
    d.rectangle([0, 0, W, bar_h], fill=track)
    fill_w = int(W * (slide_num / max(1, total)))
    d.rectangle([0, 0, fill_w, bar_h], fill=accent)


def _draw_accent_headline(
    d: ImageDraw.ImageDraw,
    xy: Tuple[int, int],
    text: str,
    font: Union[ImageFont.FreeTypeFont, ImageFont.ImageFont],
    main_color: Tuple[int, int, int],
    accent_color: Tuple[int, int, int],
    max_width: int,
    line_gap: int = 12,
    highlight_last: int = 2,
) -> int:
    """Wrap headline text and color the final 1-2 words in the accent color for magazine punch."""
    words = str(text or "").split()
    if not words:
        return xy[1]
    split_idx = max(0, len(words) - highlight_last) if len(words) >= 3 else len(words)
    lines: List[List[Tuple[str, bool]]] = []
    cur: List[Tuple[str, bool]] = []
    for i, w in enumerate(words):
        test_str = " ".join([t[0] for t in cur] + [w])
        bbox = d.textbbox((0, 0), test_str, font=font)
        if bbox[2] - bbox[0] <= max_width or not cur:
            cur.append((w, i >= split_idx))
        else:
            lines.append(cur)
            cur = [(w, i >= split_idx)]
    if cur:
        lines.append(cur)

    x0, y = xy
    space_w = float(d.textbbox((0, 0), " ", font=font)[2])
    for line in lines:
        x = float(x0)
        line_h = 0.0
        for w, is_acc in line:
            col = accent_color if is_acc else main_color
            d.text((int(x), int(y)), w, font=font, fill=col)
            bb = d.textbbox((0, 0), w, font=font)
            x += float(bb[2] - bb[0]) + space_w
            line_h = max(line_h, float(bb[3] - bb[1]))
        y += int(line_h) + line_gap
    return int(y)


def _draw_diamond(d: ImageDraw.ImageDraw, cx: int, cy: int, r: int, color: Tuple[int, int, int]) -> None:
    d.polygon([(cx, cy - r), (cx + r, cy), (cx, cy + r), (cx - r, cy)], fill=color)


def _draw_short_text(text: str, max_words: int) -> str:
    words = str(text or "").strip().split()
    if len(words) <= max_words:
        return " ".join(words)
    return " ".join(words[:max_words]).rstrip(",.;:") + "."


def render_carousel_slides(
    outline: Dict[str, Any],
    cover_bg: Image.Image,
    out_dir: str,
    logo_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Render 5 magazine-grade, photo-integrated slides + merged LinkedIn PDF + preview strip."""
    os.makedirs(out_dir, exist_ok=True)
    theme = extract_accent_theme(cover_bg)
    footer_label = str(outline.get("footer_label") or "TECH INSIGHTS")[:26].upper()

    WHITE = (252, 251, 248)
    SOFT_WHITE = (218, 224, 232)
    INK = (14, 18, 26)
    MUTED = (96, 106, 120)
    HAIR_LIGHT = (214, 218, 224)
    HAIR_DARK = (
        min(255, theme["dark_bg"][0] + 46),
        min(255, theme["dark_bg"][1] + 50),
        min(255, theme["dark_bg"][2] + 56),
    )
    slides: List[Image.Image] = []

    # ============================================================
    # SLIDE 1 — Full-Bleed Editorial Hero Cover
    # ============================================================
    cov = outline.get("cover") or {}
    s1 = _fit_cover(cover_bg).convert("RGBA")
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    for y in range(H):
        if y < 320:
            alpha = int(110 * (1 - y / 320))
        else:
            p = (y - 320) / (H - 320)
            alpha = int(45 + 205 * (p ** 1.32))
        od.line([(0, y), (W, y)], fill=(theme["dark_bg"][0], theme["dark_bg"][1], theme["dark_bg"][2], alpha))
    s1 = Image.alpha_composite(s1, overlay).convert("RGB")
    d = ImageDraw.Draw(s1)
    _draw_progress_bar(d, 1, 5, theme["accent"], HAIR_DARK)
    _add_logo(s1, logo_path, 76, 70, size=42, dark_bg=True)
    d.text((76, 515), str(cov.get("badge") or "EXECUTIVE BRIEF").upper(), font=_load_font("mono_bold", 22), fill=theme["accent"])
    d.rectangle([76, 554, 168, 560], fill=theme["accent"])
    ty = _draw_accent_headline(
        d, (76, 586),
        _draw_short_text(cov.get("title") or "Executive Insight", 7),
        _load_font("serif_bold", 94),
        WHITE, theme["accent"], W - 152, line_gap=10, highlight_last=2,
    )
    _draw_multiline(
        d, (76, min(ty + 28, 960)),
        _draw_short_text(cov.get("subtitle") or "", 18),
        _load_font("sans", 34), SOFT_WHITE, W - 152, line_gap=12,
    )
    _draw_pill(d, 76, 1110, "SWIPE  >>", theme["accent"], theme["dark_bg"], pad_x=32, pad_y=15, fnt_size=22)
    _draw_footer(d, 1, 5, footer_label, theme, dark=True)
    slides.append(s1)

    # ============================================================
    # SLIDE 2 — Split Photo Magazine Layout (NO stacked boxes!)
    # ============================================================
    sl2 = outline.get("slide_2") or {}
    s2 = Image.new("RGB", (W, H), theme["light_bg"])
    photo_h = 540
    band = _crop_photo_band(cover_bg, W, photo_h, focus_y=0.22)
    s2.paste(band, (0, 0))
    d = ImageDraw.Draw(s2)
    # Crisp accent divider bar under the cropped photo
    d.rectangle([0, photo_h, W, photo_h + 10], fill=theme["accent_deep"])
    _draw_progress_bar(d, 2, 5, theme["accent"], HAIR_DARK)
    # Giant subtle watermark "01"
    d.text((W - 235, photo_h + 36), "01", font=_load_font("display", 170), fill=(230, 232, 236))
    d.text((76, photo_h + 52), str(sl2.get("badge") or "THE SHIFT").upper(), font=_load_font("mono_bold", 21), fill=theme["accent_deep"])
    ty = _draw_accent_headline(
        d, (76, photo_h + 98),
        _draw_short_text(sl2.get("title") or "", 7),
        _load_font("serif_bold", 72),
        INK, theme["accent_deep"], W - 180, line_gap=8, highlight_last=2,
    )
    lead_text = _draw_short_text(sl2.get("lead") or sl2.get("card_text") or "", 16)
    ly = _draw_multiline(d, (76, max(ty + 24, photo_h + 290)), lead_text, _load_font("sans", 34), MUTED, W - 152, line_gap=14)
    # Minimal left-rule pull quote (open editorial, no heavy box)
    qy = max(ly + 42, 995)
    d.rectangle([76, qy, 84, min(qy + 116, 1140)], fill=theme["accent_deep"])
    quote_txt = _draw_short_text(sl2.get("quote") or sl2.get("card_text") or "", 13)
    _draw_multiline(d, (112, qy + 2), quote_txt, _load_font("serif_italic", 36), INK, W - 190, line_gap=12)
    _draw_footer(d, 2, 5, footer_label, theme, dark=False)
    slides.append(s2)

    # ============================================================
    # SLIDE 3 — Connected Vector Timeline on Blurred AI Photo
    # ============================================================
    sl3 = outline.get("slide_3") or {}
    s3 = _blurred_photo_bg(cover_bg, theme["dark_bg"], tint_alpha=212, blur_radius=28)
    d = ImageDraw.Draw(s3)
    _draw_progress_bar(d, 3, 5, theme["accent"], HAIR_DARK)
    d.text((76, 86), str(sl3.get("badge") or "02 · 3 PILLARS").upper(), font=_load_font("mono_bold", 21), fill=theme["accent"])
    _draw_accent_headline(
        d, (76, 130),
        _draw_short_text(sl3.get("title") or "Three Pillars", 6),
        _load_font("serif_bold", 78),
        WHITE, theme["accent"], W - 152, line_gap=10, highlight_last=1,
    )
    items = (sl3.get("items") or [])[:3]
    spine_x = 122
    node_ys = [445, 685, 925]
    if len(items) >= 2:
        d.line([(spine_x, node_ys[0]), (spine_x, node_ys[min(len(items), 3) - 1])], fill=theme["accent"], width=4)
    for idx, item in enumerate(items):
        ny = node_ys[idx]
        # Glowing vector node ring
        d.ellipse([spine_x - 36, ny - 36, spine_x + 36, ny + 36], fill=theme["dark_bg"], outline=theme["accent"], width=4)
        d.text((spine_x - 19, ny - 18), f"0{idx + 1}", font=_load_font("mono_bold", 28), fill=theme["accent"])
        # Open airy text beside node (zero rounded card boxes!)
        title_txt = _draw_short_text(item.get("title") or "", 4)
        desc_txt = _draw_short_text(item.get("desc") or "", 11)
        d.text((200, ny - 44), title_txt, font=_load_font("sans_bold", 44), fill=WHITE)
        _draw_multiline(d, (200, ny + 18), desc_txt, _load_font("sans", 31), SOFT_WHITE, W - 280, line_gap=10)
        if idx < len(items) - 1:
            d.line([(200, ny + 120), (W - 76, ny + 120)], fill=HAIR_DARK, width=2)
    _draw_footer(d, 3, 5, footer_label, theme, dark=True)
    slides.append(s3)

    # ============================================================
    # SLIDE 4 — Clean Swiss Split (Old vs New, NO rounded boxes!)
    # ============================================================
    sl4 = outline.get("slide_4") or {}
    s4 = Image.new("RGB", (W, H), theme["light_bg"])
    d = ImageDraw.Draw(s4)
    # Bold vertical color block on the right column half
    split_x = W // 2
    d.rectangle([split_x, 340, W, H - 110], fill=theme["dark_bg"])
    # Subtle photo strip at top corner
    top_strip = _crop_photo_band(cover_bg, W, 14, focus_y=0.6)
    s4.paste(top_strip, (0, 8))
    # Draw top progress bar AFTER photo strip so nothing overlaps it
    _draw_progress_bar(d, 4, 5, theme["accent"], HAIR_LIGHT)
    d.text((76, 78), str(sl4.get("badge") or "03 · THE SHIFT").upper(), font=_load_font("mono_bold", 21), fill=theme["accent_deep"])
    _draw_accent_headline(
        d, (76, 122),
        _draw_short_text(sl4.get("title") or "Old vs New", 7),
        _load_font("serif_bold", 74),
        INK, theme["accent_deep"], W - 152, line_gap=10, highlight_last=2,
    )
    # Column Headers (high contrast on both halves)
    d.text((76, 378), "OLD APPROACH", font=_load_font("mono_bold", 22), fill=MUTED)
    d.text((split_x + 56, 378), "MODERN STANDARD", font=_load_font("mono_bold", 22), fill=WHITE)
    d.line([(76, 422), (split_x - 42, 422)], fill=HAIR_LIGHT, width=2)
    d.line([(split_x + 56, 422), (W - 76, 422)], fill=theme["accent"], width=2)

    pairs = (sl4.get("pairs") or [])[:4]
    row_h = 185
    for idx, pair in enumerate(pairs):
        ry = 468 + idx * row_h
        b_txt = _draw_short_text(pair.get("before") or "", 5)
        a_txt = _draw_short_text(pair.get("after") or "", 5)
        _draw_diamond(d, 86, ry + 26, 7, MUTED)
        _draw_multiline(d, (112, ry + 4), b_txt, _load_font("sans", 34), MUTED, split_x - 156, line_gap=10)
        _draw_diamond(d, split_x + 66, ry + 26, 8, theme["accent"])
        _draw_multiline(d, (split_x + 92, ry + 4), a_txt, _load_font("sans_bold", 34), WHITE, W - split_x - 168, line_gap=10)
        if idx < len(pairs) - 1:
            d.line([(76, ry + 132), (split_x - 42, ry + 132)], fill=HAIR_LIGHT, width=2)
            d.line([(split_x + 56, ry + 132), (W - 76, ry + 132)], fill=HAIR_DARK, width=2)
    _draw_footer(d, 4, 5, footer_label, theme, dark=False)
    slides.append(s4)

    # ============================================================
    # SLIDE 5 — Cinematic Photo Bookend CTA
    # ============================================================
    sl5 = outline.get("slide_5") or {}
    s5 = _crop_photo_band(cover_bg, W, H, focus_y=0.72).convert("RGBA")
    ov5 = Image.new("RGBA", (W, H), (theme["dark_bg"][0], theme["dark_bg"][1], theme["dark_bg"][2], 204))
    s5 = Image.alpha_composite(s5, ov5).convert("RGB")
    d = ImageDraw.Draw(s5)
    _draw_progress_bar(d, 5, 5, theme["accent"], HAIR_DARK)
    # Oversized accent quotation mark
    d.text((70, 215), "“", font=_load_font("serif_bold", 210), fill=theme["accent"])
    d.text((82, 415), str(sl5.get("badge") or "YOUR TAKE").upper(), font=_load_font("mono_bold", 22), fill=theme["accent"])
    qy = _draw_accent_headline(
        d, (82, 472),
        _draw_short_text(sl5.get("question") or "What would you change first?", 13),
        _load_font("serif_bold", 78),
        WHITE, theme["accent"], W - 164, line_gap=14, highlight_last=2,
    )
    d.rectangle([82, min(qy + 28, 920), 210, min(qy + 34, 926)], fill=theme["accent"])
    _draw_multiline(
        d, (82, min(qy + 64, 956)),
        _draw_short_text(sl5.get("note") or "Drop your perspective in the comments.", 10),
        _load_font("sans", 34), SOFT_WHITE, W - 164, line_gap=12,
    )
    _draw_pill(d, 82, 1086, "SAVE  ·  SHARE  ·  COMMENT", theme["accent"], theme["dark_bg"], pad_x=32, pad_y=15, fnt_size=22)
    _draw_footer(d, 5, 5, footer_label, theme, dark=True)
    slides.append(s5)

    slide_paths: List[str] = []
    for i, sl in enumerate(slides, 1):
        p = os.path.join(out_dir, f"slide_{i:02d}.png")
        sl.save(p, "PNG", optimize=True)
        slide_paths.append(p)

    pdf_path = os.path.join(out_dir, "carousel.pdf")
    slides[0].save(pdf_path, "PDF", save_all=True, append_images=slides[1:], resolution=150.0)

    tw, th, gap = 320, 400, 18
    strip = Image.new("RGB", (tw * 5 + gap * 6, th + gap * 2), (218, 222, 228))
    for i, sl in enumerate(slides):
        strip.paste(sl.resize((tw, th), Image.Resampling.LANCZOS), (gap + i * (tw + gap), gap))
    preview_path = os.path.join(out_dir, "preview_strip.png")
    strip.save(preview_path, "PNG", optimize=True)

    return {
        "slide_paths": slide_paths,
        "pdf_path": pdf_path,
        "preview_path": preview_path,
        "theme": {k: f"#{v[0]:02x}{v[1]:02x}{v[2]:02x}" for k, v in theme.items()},
    }


def generate_hybrid_carousel(
    topic: str,
    brief: str,
    openai_key: str,
    static_root: str,
    profile_id: str = "default",
    profile_name: str = "",
    model: str = "gpt-6.3-astra",
    image_model: str = "gpt-image-2.6-sunburst",
    image_quality: str = "medium",
    use_ai_cover: bool = True,
    logo_path: Optional[str] = None,
) -> Dict[str, Any]:
    """End-to-end Hybrid Carousel generator returning local paths and static URLs."""
    pid = _safe_profile_id(profile_id)
    carousel_id = f"car_{int(time.time())}_{secrets.token_hex(3)}"
    out_dir = os.path.join(static_root, "generated", pid, "carousels", carousel_id)

    outline = generate_carousel_outline(
        topic=topic,
        brief=brief,
        openai_key=openai_key,
        model=model,
        profile_name=profile_name,
    )
    if use_ai_cover:
        cover_bg, used_ai = generate_cover_photo(
            outline.get("cover_photo_prompt", ""),
            openai_key=openai_key,
            image_model=image_model,
            quality=image_quality,
        )
    else:
        cover_bg, used_ai = _procedural_fallback_bg(), False

    rendered = render_carousel_slides(outline, cover_bg, out_dir, logo_path=logo_path)
    base_url = f"/static/generated/{pid}/carousels/{carousel_id}"

    result = {
        "carousel_id": carousel_id,
        "profile_id": pid,
        "topic": topic,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "used_ai_cover": used_ai,
        "image_quality": image_quality if used_ai else "none",
        "theme": rendered["theme"],
        "pdf_url": f"{base_url}/carousel.pdf",
        "preview_url": f"{base_url}/preview_strip.png",
        "slide_urls": [f"{base_url}/slide_{i:02d}.png" for i in range(1, len(rendered["slide_paths"]) + 1)],
        "outline": outline,
    }
    with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    return result


def list_profile_carousels(static_root: str, profile_id: str, limit: int = 10) -> List[Dict[str, Any]]:
    pid = _safe_profile_id(profile_id)
    base_dir = os.path.join(static_root, "generated", pid, "carousels")
    if not os.path.isdir(base_dir):
        return []
    items: List[Dict[str, Any]] = []
    for entry in sorted(os.listdir(base_dir), reverse=True):
        meta_path = os.path.join(base_dir, entry, "meta.json")
        if not os.path.exists(meta_path):
            continue
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                items.append(json.load(f))
        except Exception:
            continue
        if len(items) >= limit:
            break
    return items
