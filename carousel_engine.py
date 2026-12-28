"""Hybrid AI Cover + Auto-Themed Carousel Engine (PDF for LinkedIn, 4:5 PNGs for Instagram).

Works on both Windows and Linux (Docker / AWS EC2) by resolving system fonts automatically.
Generates ONE text-free AI cover background photo, extracts its dominant color palette, and
renders all 5 slides + merged PDF + preview strip with crisp Pillow typography.
"""

from __future__ import annotations

import base64
import colorsys
import json
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

import requests
from PIL import Image, ImageDraw, ImageFont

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


def _load_font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    for path in _FONT_CANDIDATES.get(kind, []):
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


def _safe_profile_id(profile_id: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "", str(profile_id or "default").strip().lower()) or "default"


def _wrap_text(draw: ImageDraw.ImageDraw, text: str, fnt: ImageFont.FreeTypeFont, max_width: int) -> List[str]:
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
    fnt: ImageFont.FreeTypeFont,
    fill: Tuple[int, int, int],
    max_width: int,
    line_gap: int = 14,
) -> int:
    x, y = xy
    for line in _wrap_text(draw, text, fnt, max_width):
        draw.text((x, y), line, font=fnt, fill=fill)
        bb = draw.textbbox((x, y), line, font=fnt)
        y += max(1, (bb[3] - bb[1])) + line_gap
    return y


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
    pixels = list(small.get_flattened_data()) if hasattr(small, "get_flattened_data") else list(small.getdata())
    best_sat = -1.0
    accent_rgb = (45, 180, 160)
    for r, g, b in pixels[::3]:
        h, s, v = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)
        if 0.35 < v < 0.92 and s > best_sat:
            best_sat = s
            accent_rgb = (r, g, b)

    ah, asat, _ = colorsys.rgb_to_hsv(*(c / 255.0 for c in accent_rgb))
    sat_clamped = min(0.82, max(0.48, asat))
    to_rgb = lambda h, s, v: tuple(int(c * 255) for c in colorsys.hsv_to_rgb(h, s, v))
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
        "- Return ONLY valid JSON matching the exact schema requested."
    )
    user = (
        f"Author/Profile: {profile_name or 'Executive Leader'}\n"
        f"Topic: {topic}\n"
        f"Verified Brief: {(brief or 'None — stay strictly conceptual, do not invent numbers.')[:1800]}\n\n"
        "Return ONLY this JSON object:\n"
        "{\n"
        '  "footer_label": "SHORT 2-3 WORD CATEGORY",\n'
        '  "cover": {\n'
        '    "badge": "CATEGORY · GUIDE",\n'
        '    "title": "Punchy 4-6 word headline",\n'
        '    "subtitle": "Crisp 14-20 word executive summary"\n'
        '  },\n'
        '  "slide_2": {\n'
        '    "badge": "01 · THE SHIFT",\n'
        '    "title": "5-8 word headline",\n'
        '    "lead": "18-26 word framing paragraph",\n'
        '    "card_label": "KEY PRINCIPLE",\n'
        '    "card_text": "16-24 word takeaway",\n'
        '    "quote": "14-20 word sharp quote"\n'
        '  },\n'
        '  "slide_3": {\n'
        '    "badge": "02 · 3 PILLARS",\n'
        '    "title": "4-7 word headline",\n'
        '    "items": [\n'
        '      {"title": "3-4 word title", "desc": "10-14 word explanation"},\n'
        '      {"title": "3-4 word title", "desc": "10-14 word explanation"},\n'
        '      {"title": "3-4 word title", "desc": "10-14 word explanation"}\n'
        '    ]\n'
        '  },\n'
        '  "slide_4": {\n'
        '    "badge": "03 · OLD VS MODERN",\n'
        '    "title": "4-7 word headline",\n'
        '    "pairs": [\n'
        '      {"before": "4-6 words", "after": "4-6 words"},\n'
        '      {"before": "4-6 words", "after": "4-6 words"},\n'
        '      {"before": "4-6 words", "after": "4-6 words"},\n'
        '      {"before": "4-6 words", "after": "4-6 words"}\n'
        '    ]\n'
        '  },\n'
        '  "slide_5": {\n'
        '    "badge": "DISCUSSION",\n'
        '    "question": "Sharp 10-15 word closing question?",\n'
        '    "note": "Short 10-16 word closing line"\n'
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
        f"{(cover_prompt or 'Sleek modern executive technology architecture with warm ambient lighting').strip()} "
        "Photographic realism, magazine cover quality, shallow depth of field. "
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
                from io import BytesIO
                raw = base64.b64decode(item["b64_json"])
                return _fit_cover(Image.open(BytesIO(raw))), True
    except Exception as e:
        print(f"[Carousel] Cover photo fallback triggered: {e}")
    return _procedural_fallback_bg(), False


def render_carousel_slides(
    outline: Dict[str, Any],
    cover_bg: Image.Image,
    out_dir: str,
    logo_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Render 5 auto-themed slides + merged LinkedIn PDF + horizontal preview strip."""
    os.makedirs(out_dir, exist_ok=True)
    theme = extract_accent_theme(cover_bg)
    footer_label = str(outline.get("footer_label") or "TECH INSIGHTS")[:28]

    WHITE = (252, 251, 248)
    INK = (16, 20, 28)
    MUTED = (82, 92, 106)
    slides: List[Image.Image] = []

    # Slide 1 — Hybrid AI Cover
    cov = outline.get("cover") or {}
    s1 = _fit_cover(cover_bg).convert("RGBA")
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    for y in range(H):
        if y < 380:
            alpha = int(115 * (1 - y / 380))
        else:
            p = (y - 380) / (H - 380)
            alpha = int(60 + 185 * (p ** 1.35))
        od.line([(0, y), (W, y)], fill=(theme["dark_bg"][0], theme["dark_bg"][1], theme["dark_bg"][2], alpha))
    s1 = Image.alpha_composite(s1, overlay).convert("RGB")
    d = ImageDraw.Draw(s1)
    _add_logo(s1, logo_path, 80, 78, size=44, dark_bg=True)
    _draw_pill(d, 80, 560, cov.get("badge") or "GUIDE", theme["dark_card"], theme["accent"])
    ty = _draw_multiline(d, (80, 642), cov.get("title") or "Executive Insight", _load_font("serif_bold", 80), WHITE, W - 160, line_gap=14)
    d.rectangle([80, min(ty + 18, 910), 210, min(ty + 24, 916)], fill=theme["accent"])
    _draw_multiline(d, (80, min(ty + 52, 945)), cov.get("subtitle") or "", _load_font("sans", 32), (220, 226, 232), W - 160, line_gap=14)
    _draw_pill(d, 80, 1110, "SWIPE  >>", theme["accent"], theme["dark_bg"], pad_x=30, pad_y=14, fnt_size=22)
    _draw_footer(d, 1, 5, footer_label, theme, dark=True)
    slides.append(s1)

    # Slide 2 — The Shift
    sl2 = outline.get("slide_2") or {}
    s2 = Image.new("RGB", (W, H), theme["light_bg"])
    d = ImageDraw.Draw(s2)
    _draw_pill(d, 80, 92, sl2.get("badge") or "01 · THE SHIFT", theme["tint_pill"], theme["accent_deep"])
    _add_logo(s2, logo_path, W - 130, 84, size=46, dark_bg=False)
    ty = _draw_multiline(d, (80, 185), sl2.get("title") or "", _load_font("serif_bold", 62), INK, W - 160, line_gap=14)
    _draw_multiline(d, (80, max(ty + 26, 360)), sl2.get("lead") or "", _load_font("sans", 31), MUTED, W - 160, line_gap=15)
    d.rounded_rectangle([80, 600, W - 80, 848], radius=24, fill=WHITE, outline=theme["accent_deep"], width=3)
    d.rectangle([80, 600, 98, 848], fill=theme["accent_deep"])
    d.text((132, 636), str(sl2.get("card_label") or "KEY PRINCIPLE").upper(), font=_load_font("mono_bold", 23), fill=theme["accent_deep"])
    _draw_multiline(d, (132, 686), sl2.get("card_text") or "", _load_font("sans_bold", 31), INK, W - 270, line_gap=13)
    d.rounded_rectangle([80, 896, W - 80, 1085], radius=24, fill=theme["dark_bg"])
    _draw_multiline(d, (124, 940), sl2.get("quote") or "", _load_font("serif_italic", 33), WHITE, W - 248, line_gap=14)
    _draw_footer(d, 2, 5, footer_label, theme, dark=False)
    slides.append(s2)

    # Slide 3 — 3 Pillars
    sl3 = outline.get("slide_3") or {}
    s3 = Image.new("RGB", (W, H), theme["dark_bg"])
    d = ImageDraw.Draw(s3)
    _draw_pill(d, 80, 92, sl3.get("badge") or "02 · 3 PILLARS", theme["dark_card"], theme["accent"])
    _add_logo(s3, logo_path, W - 142, 82, size=40, dark_bg=True)
    _draw_multiline(d, (80, 185), sl3.get("title") or "", _load_font("serif_bold", 62), WHITE, W - 160, line_gap=14)
    cy = 395
    for idx, item in enumerate((sl3.get("items") or [])[:3], 1):
        d.rounded_rectangle([80, cy, W - 80, cy + 208], radius=24, fill=theme["dark_card"], outline=theme["accent"], width=2)
        d.text((118, cy + 40), f"0{idx}", font=_load_font("display", 64), fill=theme["accent"])
        d.text((232, cy + 42), str(item.get("title") or "")[:34], font=_load_font("sans_bold", 33), fill=WHITE)
        _draw_multiline(d, (232, cy + 96), str(item.get("desc") or ""), _load_font("sans", 26), (200, 210, 220), W - 350, line_gap=10)
        cy += 240
    _draw_footer(d, 3, 5, footer_label, theme, dark=True)
    slides.append(s3)

    # Slide 4 — Old vs Modern
    sl4 = outline.get("slide_4") or {}
    s4 = Image.new("RGB", (W, H), theme["light_bg"])
    d = ImageDraw.Draw(s4)
    _draw_pill(d, 80, 92, sl4.get("badge") or "03 · OLD VS MODERN", theme["tint_pill"], theme["accent_deep"])
    _add_logo(s4, logo_path, W - 130, 84, size=46, dark_bg=False)
    _draw_multiline(d, (80, 185), sl4.get("title") or "", _load_font("serif_bold", 62), INK, W - 160, line_gap=14)
    py = 405
    for pair in (sl4.get("pairs") or [])[:4]:
        d.rounded_rectangle([80, py, 515, py + 145], radius=18, fill=WHITE, outline=(210, 216, 224), width=2)
        d.text((108, py + 24), "BEFORE", font=_load_font("mono_bold", 19), fill=MUTED)
        _draw_multiline(d, (108, py + 58), str(pair.get("before") or ""), _load_font("sans", 26), MUTED, 380, line_gap=8)
        d.rounded_rectangle([565, py, W - 80, py + 145], radius=18, fill=theme["dark_bg"])
        d.text((593, py + 24), "MODERN", font=_load_font("mono_bold", 19), fill=theme["accent"])
        _draw_multiline(d, (593, py + 58), str(pair.get("after") or ""), _load_font("sans_bold", 26), WHITE, 380, line_gap=8)
        py += 172
    _draw_footer(d, 4, 5, footer_label, theme, dark=False)
    slides.append(s4)

    # Slide 5 — Closing CTA
    sl5 = outline.get("slide_5") or {}
    s5 = Image.new("RGB", (W, H), theme["dark_bg"])
    d = ImageDraw.Draw(s5)
    d.rounded_rectangle([54, 54, W - 54, H - 145], radius=28, outline=theme["accent"], width=2)
    _add_logo(s5, logo_path, 96, 98, size=42, dark_bg=True)
    _draw_pill(d, 96, 270, sl5.get("badge") or "DISCUSSION", theme["dark_card"], theme["accent"])
    qy = _draw_multiline(d, (96, 380), sl5.get("question") or "", _load_font("serif_bold", 62), WHITE, W - 192, line_gap=18)
    d.rectangle([96, min(qy + 24, 830), 230, min(qy + 30, 836)], fill=theme["accent"])
    _draw_multiline(d, (96, min(qy + 64, 870)), sl5.get("note") or "", _load_font("sans", 30), (210, 220, 230), W - 192, line_gap=14)
    _draw_pill(d, 96, 1065, "SAVE  ·  SHARE  ·  COMMENT", theme["accent"], theme["dark_bg"], pad_x=28, pad_y=14, fnt_size=22)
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
