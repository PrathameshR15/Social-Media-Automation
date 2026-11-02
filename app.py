import os
import io
import re
import json
import time
import random
import threading
import datetime
import pytz
import requests
import pandas as pd
from flask import Flask, render_template, jsonify, request, session
from dotenv import load_dotenv
from apscheduler.schedulers.background import BackgroundScheduler

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "social_media_automate_secret_key_2026")

GRAPH_API_VERSION = "v21.0"
GRAPH_API_BASE = f"https://graph.facebook.com/{GRAPH_API_VERSION}"
DEFAULT_SHEET_URL = "https://docs.google.com/spreadsheets/d/1s6EbLpmRESY7y1fSrwAjY1k2nyu12RTHWHRNMUY77Tk/export?format=csv"
IST = pytz.timezone("Asia/Kolkata")

CONFIG_PATH = os.path.join(os.path.dirname(__file__), ".env")
RULEBOOK_FILE = os.path.join(os.path.dirname(__file__), "rulebook.json")

DEFAULT_RULES = (
    "1. Start with an irresistible 1-line hook with relevant emojis.\n"
    "2. Provide 2-3 clear, insightful, easy-to-read sentences explaining the concept with value for the reader.\n"
    "3. Include a short engaging call to action (e.g. ask a question or invite thoughts in comments).\n"
    "4. Include 5 trending, high-relevance hashtags tailored for SEO and discoverability.\n"
    "5. Keep tone professional, authoritative yet friendly.\n"
    "6. Output ONLY the ready-to-post caption text. Do NOT add preamble, intro notes, or markdown title headers like '# Post'."
)

if not os.path.exists(RULEBOOK_FILE):
    with open(RULEBOOK_FILE, "w", encoding="utf-8") as f:
        json.dump({"prompt_rules": DEFAULT_RULES}, f, indent=2)

APPROVALS_FILE = os.path.join(os.path.dirname(__file__), "pending_approvals.json")
LOGS_FILE = os.path.join(os.path.dirname(__file__), "publish_logs.json")
AUTOMATION_STATE_FILE = os.path.join(os.path.dirname(__file__), "automation_state.json")

def load_automation_state():
    defaults = {"automation_enabled": True, "disabled_items": {}}
    if os.path.exists(AUTOMATION_STATE_FILE):
        try:
            with open(AUTOMATION_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return {**defaults, **data}
        except Exception:
            return defaults
    return defaults

def save_automation_state(state):
    try:
        with open(AUTOMATION_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        print("Error saving automation state:", e)

def load_pending_approvals():
    if os.path.exists(APPROVALS_FILE):
        try:
            with open(APPROVALS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def save_pending_approvals(data):
    try:
        with open(APPROVALS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print("Error saving approvals:", e)


def load_publish_logs():
    if os.path.exists(LOGS_FILE):
        try:
            with open(LOGS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []
    return []

def save_publish_logs(logs):
    try:
        with open(LOGS_FILE, "w", encoding="utf-8") as f:
            json.dump(logs[:50], f, indent=2)
    except Exception as e:
        print("Error saving logs:", e)

publish_logs = load_publish_logs()
cached_calendar = []
pending_approvals = load_pending_approvals()

TEST_MESSAGES = [
    "Testing automated Facebook Page posting - all systems operational! 🚀",
    "Quick connectivity test post from our developer sandbox. ✅",
    "Hello world! Validating Graph API integration today. 🌐",
    "Routine automated test message: verification in progress. 🛠️",
    "Testing feed publishing workflow. Status: normal. 📡",
    "Checking Page token permissions and API connectivity. 🔑",
    "Automated check-in: Page feed API is responsive. 📊",
    "Diagnostic ping: publishing single test update. ⚡",
    "Verifying Graph API post endpoint functionality. 🎯",
    "Test post complete. Everything looks great! ✨"
]


def get_config():
    load_dotenv(override=True)
    return {
        "page_id": os.getenv("FACEBOOK_PAGE_ID", "").strip(),
        "page_token": os.getenv("FACEBOOK_PAGE_ACCESS_TOKEN", "").strip(),
        "app_id": os.getenv("META_APP_ID", "").strip(),
        "app_secret": os.getenv("META_APP_SECRET", "").strip(),
        "instagram_id": os.getenv("INSTAGRAM_ACCOUNT_ID", "17841409366657247").strip(),
        "mistral_key": os.getenv("MISTRAL_API_KEY", "").strip(),
        "sheet_url": os.getenv("GOOGLE_SHEET_URL", DEFAULT_SHEET_URL).strip(),
        "admin_password": os.getenv("ADMIN_PASSWORD", "admin123").strip(),
        "telegram_token": os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        "telegram_chat_id": os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        "daily_post_time": os.getenv("DAILY_POST_TIME", "09:00").strip()
    }


def save_env_config(updates):
    env_lines = []
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            env_lines = f.readlines()

    existing_keys = set()
    new_lines = []
    for line in env_lines:
        line_clean = line.strip()
        if "=" in line_clean and not line_clean.startswith("#"):
            k = line_clean.split("=", 1)[0].strip()
            if k in updates:
                new_lines.append(f"{k}={updates[k]}\n")
                existing_keys.add(k)
                continue
        new_lines.append(line)

    for k, v in updates.items():
        if k not in existing_keys:
            new_lines.append(f"{k}={v}\n")

    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        f.writelines(new_lines)
    load_dotenv(override=True)


def get_rulebook():
    if os.path.exists(RULEBOOK_FILE):
        try:
            with open(RULEBOOK_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get("prompt_rules", DEFAULT_RULES)
        except Exception:
            return DEFAULT_RULES
    return DEFAULT_RULES


def save_rulebook(rules_text):
    with open(RULEBOOK_FILE, "w", encoding="utf-8") as f:
        json.dump({"prompt_rules": rules_text}, f, indent=2)


def sanitize_meta_error(response_json):
    if isinstance(response_json, dict) and "error" in response_json:
        err = response_json["error"]
        msg = err.get("message", "Unknown Meta API error")
        err_type = err.get("type", "OAuthException")
        code = err.get("code", "N/A")
        return f"{err_type} (Code {code}): {msg}"
    return "Unknown API error response received from Meta."


def convert_drive_url(url):
    if not url:
        return ""
    url = url.strip()
    match = re.search(r"id=([a-zA-Z0-9_-]+)", url)
    if not match:
        match = re.search(r"/d/([a-zA-Z0-9_-]+)", url)
    if match:
        file_id = match.group(1)
        return f"https://drive.google.com/uc?export=view&id={file_id}"
    return url


def parse_calendar_df(df):
    if df is None or df.empty:
        return []

    # If df columns look like Unnamed or lack Topic, find actual header row
    cols_str = [str(col).strip() for col in df.columns]
    has_topic = any(c.lower() == "topic" for c in cols_str)
    
    if not has_topic:
        for r_idx in range(min(5, len(df))):
            row_vals = [str(v).strip().lower() for v in df.iloc[r_idx].values]
            if "topic" in row_vals:
                df.columns = [str(v).strip() for v in df.iloc[r_idx].values]
                df = df.iloc[r_idx + 1:].reset_index(drop=True)
                break

    df.columns = [str(col).strip() for col in df.columns]
    items = []
    
    # Look for separate explicit Time column if provided by user in the sheet
    # Priority: exact 'Scheduled Time', then columns containing 'time' or 'timing' (excluding 'scheduled at')
    time_col_name = None
    for col in df.columns:
        c_low = col.lower().strip()
        if c_low in ["scheduled time", "time", "timing", "post time", "publish time"]:
            time_col_name = col
            break
    if not time_col_name:
        for col in df.columns:
            c_low = col.lower().strip()
            if ("time" in c_low or "timing" in c_low) and "at" not in c_low:
                time_col_name = col
                break

    for idx, row in df.iterrows():
        topic = str(row.get("Topic", "")).strip()
        if not topic or topic.lower() == "nan":
            continue

        scheduled_val = str(row.get("Scheduled At (IST)", "")).strip()
        scheduled_date = ""
        scheduled_time = ""

        # Check explicit separate Time column first
        if time_col_name:
            t_raw = str(row.get(time_col_name, "")).strip()
            if t_raw and t_raw.lower() != "nan":
                # Parse potential time formats e.g. '06:00', '14:30', '2:30 PM', '14:30:00'
                m = re.search(r'(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?', t_raw, re.IGNORECASE)
                if m:
                    h = int(m.group(1))
                    minute = int(m.group(2))
                    ampm = m.group(3)
                    if ampm:
                        if ampm.upper() == "PM" and h < 12:
                            h += 12
                        elif ampm.upper() == "AM" and h == 12:
                            h = 0
                    scheduled_time = f"{h:02d}:{minute:02d}"
                else:
                    scheduled_time = t_raw

        # Parse Scheduled At column
        if scheduled_val and scheduled_val.lower() != "nan":
            try:
                parsed_dt = pd.to_datetime(scheduled_val, dayfirst=False)
                scheduled_date = parsed_dt.strftime("%Y-%m-%d")
                # If Scheduled At contains time (e.g. "2026-10-31 15:30" or "31-10-2026 3:30 PM") and no separate time was found
                if not scheduled_time and re.search(r'\d{1,2}:\d{2}', scheduled_val):
                    scheduled_time = parsed_dt.strftime("%H:%M")
            except Exception:
                scheduled_date = scheduled_val[:10]

        media_link = str(row.get("Media Link", "")).strip()
        if media_link.lower() == "nan":
            media_link = ""

        prompt_guidance = str(row.get("Image Prompt", "")).strip()
        if prompt_guidance.lower() == "nan":
            prompt_guidance = ""

        post_text = str(row.get("Post Text", "")).strip()
        if post_text.lower() == "nan":
            post_text = ""

        approval = str(row.get("Approval", "Approved")).strip()
        if approval.lower() == "nan":
            approval = "Approved"

        status = str(row.get("Status", "Pending")).strip()
        if status.lower() == "nan":
            status = "Pending"

        row_id = f"item_{scheduled_date}_{scheduled_time or 'any'}_{idx}"
        auto_state = load_automation_state()
        disabled_map = auto_state.get("disabled_items", {})
        is_item_enabled = disabled_map.get(row_id, True)

        items.append({
            "id": row_id,
            "row_index": idx,
            "scheduled_date": scheduled_date,
            "scheduled_time": scheduled_time,
            "topic": topic,
            "platform": str(row.get("Platform", "Facebook, Instagram")).strip(),
            "media_link": convert_drive_url(media_link),
            "image_prompt": prompt_guidance,
            "post_text": post_text,
            "approval": approval,
            "status": status,
            "enabled": is_item_enabled
        })
    return items




def fetch_sheet_calendar():
    global cached_calendar
    config = get_config()
    sheet_url = config["sheet_url"]

    if "spreadsheets/d/" in sheet_url and "export?format=csv" not in sheet_url:
        match = re.search(r"/d/([a-zA-Z0-9_-]+)", sheet_url)
        if match:
            sheet_url = f"https://docs.google.com/spreadsheets/d/{match.group(1)}/export?format=csv"

    try:
        res = requests.get(sheet_url, timeout=12)
        if res.status_code == 200:
            df = pd.read_csv(io.StringIO(res.text), skiprows=1)
            cached_calendar = parse_calendar_df(df)
            return cached_calendar, None
        else:
            return cached_calendar, f"HTTP {res.status_code} fetching Google Sheet"
    except Exception as e:
        return cached_calendar, f"Failed to fetch sheet: {str(e)}"


def generate_ai_caption_variations(topic, extra_prompt="", custom_rules=None):
    """
    Generate TWO distinct A/B caption variations using Mistral AI:
    Option A: Engagement & Story hook (questions, curiosity, discussion).
    Option B: Educational breakdown (bullet points, takeaways, save/share).
    """
    config = get_config()
    api_key = config["mistral_key"]
    if not api_key:
        return None, None, "MISTRAL_API_KEY is not configured."

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    rules_to_use = custom_rules if custom_rules else get_rulebook()

    user_instructions = (
        f"You are a professional social media manager. Generate TWO distinct high-converting social media caption variations for the topic: '{topic}'.\n"
        f"Context/Focus: {extra_prompt if extra_prompt else 'None'}\n\n"
        f"Global Prompt Guidelines:\n{rules_to_use}\n\n"
        "Return a JSON object with exactly two keys:\n"
        "1. 'option_a': A curiosity-driven story hook asking an intriguing question to trigger comments and conversations.\n"
        "2. 'option_b': An educational, value-packed breakdown with numbered or bulleted takeaways and a save/share call to action.\n"
        "Both options must include 5 trending SEO hashtags. Return ONLY JSON."
    )

    payload = {
        "model": "open-mistral-7b",
        "messages": [{"role": "user", "content": user_instructions}],
        "response_format": {"type": "json_object"},
        "temperature": 0.7,
        "max_tokens": 700
    }

    try:
        response = requests.post("https://api.mistral.ai/v1/chat/completions", headers=headers, json=payload, timeout=25)
        data = response.json()
        if response.status_code == 200 and "choices" in data:
            raw_content = data["choices"][0]["message"]["content"].strip()
            parsed = json.loads(raw_content)
            
            # Extract option a & b
            opt_a = parsed.get("option_a")
            if isinstance(opt_a, dict):
                opt_a = opt_a.get("caption", str(opt_a))
            opt_b = parsed.get("option_b")
            if isinstance(opt_b, dict):
                opt_b = opt_b.get("caption", str(opt_b))

            return opt_a, opt_b, None
        else:
            err_msg = data.get("message", response.text)
            return None, None, f"Mistral API error: {err_msg}"
    except Exception as e:
        return None, None, f"Mistral request failed: {str(e)}"


def generate_ai_caption(topic, extra_prompt="", custom_rules=None):
    opt_a, opt_b, err = generate_ai_caption_variations(topic, extra_prompt, custom_rules)
    if opt_a:
        return opt_a, None
    return None, err


def generate_ai_alt_text(topic, extra_prompt=""):
    """
    Generate an SEO-optimized, concise 1-sentence Alt-Text description for Meta search indexing.
    """
    config = get_config()
    api_key = config["mistral_key"]
    if not api_key:
        return f"Graphic illustrating {topic}"

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    instructions = (
        f"Generate a clear, 1-sentence SEO-rich Image Alt-Text for the topic: '{topic}'.\n"
        f"Visual Context: {extra_prompt if extra_prompt else 'Educational diagram/infographic'}\n"
        "Requirements:\n"
        "1. Describe the visual content clearly and naturally for accessibility and search indexing.\n"
        "2. Include 2-3 primary search keywords relevant to the topic.\n"
        "3. Output ONLY the raw alt text sentence without quotes, preamble, or formatting."
    )

    payload = {
        "model": "open-mistral-7b",
        "messages": [{"role": "user", "content": instructions}],
        "temperature": 0.5,
        "max_tokens": 100
    }

    try:
        res = requests.post("https://api.mistral.ai/v1/chat/completions", headers=headers, json=payload, timeout=12)
        if res.status_code == 200:
            data = res.json()
            alt = data["choices"][0]["message"]["content"].strip().strip('"').strip("'")
            return alt if alt else f"Graphic illustrating {topic}"
    except Exception:
        pass
    return f"Infographic diagram explaining {topic} with practical concepts and workflows"


def publish_to_facebook(caption, image_url=None, alt_text=None):
    config = get_config()
    page_id = config["page_id"]
    page_token = config["page_token"]

    if not page_id or not page_token:
        return False, None, "Missing Facebook credentials."

    if image_url:
        try:
            img_res = requests.get(image_url, timeout=20)
            if img_res.status_code == 200 and len(img_res.content) > 1000:
                files = {"source": ("image.png", img_res.content, "image/png")}
                data = {
                    "caption": caption,
                    "access_token": page_token
                }
                if alt_text:
                    data["alt_text_custom"] = alt_text

                url = f"{GRAPH_API_BASE}/{page_id}/photos"
                res = requests.post(url, files=files, data=data, timeout=30)
                res_data = res.json()
                if res.status_code == 200 and "id" in res_data:
                    post_id = res_data.get("post_id") or res_data.get("id")
                    return True, post_id, None
                else:
                    return False, None, f"Photo upload error: {sanitize_meta_error(res_data)}"
        except Exception as e:
            print(f"Warning: Image download failed ({e}), falling back to text feed.")

    url = f"{GRAPH_API_BASE}/{page_id}/feed"
    payload = {"message": caption, "access_token": page_token}
    try:
        res = requests.post(url, data=payload, timeout=15)
        res_data = res.json()
        if res.status_code == 200 and "id" in res_data:
            return True, res_data.get("id"), None
        else:
            return False, None, sanitize_meta_error(res_data)
    except Exception as e:
        return False, None, f"Feed post request error: {str(e)}"


def publish_to_instagram(caption, image_url, alt_text=None):
    config = get_config()
    ig_id = config["instagram_id"]
    token = config["page_token"]

    if not ig_id or not token:
        return False, None, "Missing Instagram Account ID or Page Access Token."

    if not image_url:
        return False, None, "Instagram feed requires an image URL."

    container_url = f"{GRAPH_API_BASE}/{ig_id}/media"
    container_payload = {
        "image_url": image_url,
        "caption": caption,
        "access_token": token
    }
    if alt_text:
        container_payload["alt_text"] = alt_text

    try:
        c_res = requests.post(container_url, data=container_payload, timeout=25)
        c_data = c_res.json()
        if c_res.status_code != 200 or "id" not in c_data:
            return False, None, f"Container creation failed: {sanitize_meta_error(c_data)}"

        creation_id = c_data["id"]

        for _ in range(6):
            time.sleep(3)
            status_res = requests.get(f"{GRAPH_API_BASE}/{creation_id}?fields=status_code&access_token={token}", timeout=10)
            status_data = status_res.json()
            status_code = status_data.get("status_code")
            if status_code == "FINISHED":
                break
            elif status_code == "ERROR":
                return False, None, "Instagram rejected media container."

        pub_url = f"{GRAPH_API_BASE}/{ig_id}/media_publish"
        pub_payload = {
            "creation_id": creation_id,
            "access_token": token
        }
        p_res = requests.post(pub_url, data=pub_payload, timeout=20)
        p_data = p_res.json()
        if p_res.status_code == 200 and "id" in p_data:
            ig_post_id = p_data["id"]
            permalink = None
            try:
                perma_res = requests.get(f"{GRAPH_API_BASE}/{ig_post_id}?fields=permalink&access_token={token}", timeout=10)
                permalink = perma_res.json().get("permalink")
            except Exception:
                pass
            return True, ig_post_id, permalink
        else:
            return False, None, f"Instagram publish failed: {sanitize_meta_error(p_data)}"
    except Exception as e:
        return False, None, f"Instagram API error: {str(e)}"


# --- TELEGRAM APPROVAL BOT INTEGRATION ---

def send_telegram_approval_request(req_id, topic, opt_a, opt_b, image_url, platforms, alt_text=""):
    """
    Sends the generated content to the Telegram chat with inline Approve Option A, Option B & Reject buttons.
    """
    config = get_config()
    token = config["telegram_token"]
    chat_id = config["telegram_chat_id"]

    if not token or not chat_id:
        return False, "Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID in .env."

    platforms_label = ", ".join([p.capitalize() for p in platforms])
    
    header_text = (
        f"🚨 *NEW POST APPROVAL (A/B TESTING)*\n\n"
        f"📌 *Topic:* {topic}\n"
        f"🎯 *Destinations:* {platforms_label}\n"
        f"🏷️ *SEO Alt-Text:* _{alt_text}_\n\n"
        f"━━━━━━━━━━━━━━━\n"
        f"🅰️ *OPTION A (Curiosity & Discussion):*\n{opt_a}\n\n"
        f"━━━━━━━━━━━━━━━\n"
        f"🅱️ *OPTION B (Breakdown & Educational):*\n{opt_b}\n\n"
        f"📅 *Generated:* {datetime.datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S IST')}"
    )

    inline_keyboard = {
        "inline_keyboard": [
            [
                {"text": "🅰️ Approve Option A", "callback_data": f"approve_a:{req_id}"},
                {"text": "🅱️ Approve Option B", "callback_data": f"approve_b:{req_id}"}
            ],
            [
                {"text": "❌ Reject (Cancel)", "callback_data": f"reject:{req_id}"}
            ]
        ]
    }

    try:
        # If image is attached, send photo first with topic headline
        if image_url:
            photo_caption = (
                f"🚨 *NEW POST APPROVAL (A/B TESTING)*\n"
                f"📌 *Topic:* {topic}\n"
                f"🎯 *Destinations:* {platforms_label}\n"
                f"🏷️ *SEO Alt-Text:* _{alt_text}_"
            )
            photo_url = f"https://api.telegram.org/bot{token}/sendPhoto"
            payload_photo = {
                "chat_id": chat_id,
                "photo": image_url,
                "caption": photo_caption[:1020],
                "parse_mode": "Markdown"
            }
            try:
                requests.post(photo_url, json=payload_photo, timeout=20)
            except Exception as pe:
                print("Warning: Photo sending in Telegram failed:", pe)

        # Full un-truncated text card with buttons (Telegram text limit is 4096 characters)
        full_text_card = (
            f"📌 *Topic:* {topic}\n"
            f"🎯 *Destinations:* {platforms_label}\n"
            f"🏷️ *SEO Alt-Text:* _{alt_text}_\n\n"
            f"━━━━━━━━━━━━━━━━━━\n"
            f"🅰️ *OPTION A (Curiosity & Discussion):*\n\n{opt_a}\n\n"
            f"━━━━━━━━━━━━━━━━━━\n"
            f"🅱️ *OPTION B (Breakdown & Educational):*\n\n{opt_b}\n\n"
            f"━━━━━━━━━━━━━━━━━━\n"
            f"👇 *Tap an option below to approve and publish immediately:*"
        )

        msg_url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload_msg = {
            "chat_id": chat_id,
            "text": full_text_card[:4090],
            "parse_mode": "Markdown",
            "reply_markup": json.dumps(inline_keyboard)
        }
        res = requests.post(msg_url, json=payload_msg, timeout=15)
        if res.status_code == 200:
            return True, None
        return False, f"Telegram API error: {res.text}"
    except Exception as e:
        return False, f"Telegram send failed: {str(e)}"


def perform_actual_publishing(target_item, caption, platforms, alt_text=None):
    """
    Publish to Meta (Facebook / Instagram) once approved with SEO Alt-Text.
    """
    global publish_logs
    now_ist = datetime.datetime.now(IST)
    topic = target_item.get("topic")
    image_link = target_item.get("media_link")

    do_fb = "facebook" in platforms
    do_ig = "instagram" in platforms

    config = get_config()
    fb_url = None
    ig_url = None
    fb_result = None
    ig_result = None
    messages = []
    overall_success = False

    if do_fb:
        fb_success, fb_id, fb_err = publish_to_facebook(caption, image_link, alt_text=alt_text)
        if fb_success:
            fb_result = fb_id
            overall_success = True
            fb_url = f"https://www.facebook.com/{fb_id}"
            messages.append(f"Facebook: {fb_id}")
        else:
            messages.append(f"Facebook Error: {fb_err}")

    if do_ig:
        ig_success, ig_id, ig_link = publish_to_instagram(caption, image_link, alt_text=alt_text)
        if ig_success:
            ig_result = ig_id
            ig_url = ig_link
            overall_success = True
            messages.append(f"Instagram: {ig_id}" + (f" ({ig_link})" if ig_link else ""))
        else:
            messages.append(f"Instagram Error: {ig_link or ig_id or 'Failed'}")

    steps = [
        {"step": 1, "name": "Content Ingestion", "desc": f"Topic '{topic}' approved", "status": "completed"},
        {"step": 2, "name": "AI Caption Variations", "desc": "Caption finalized and formatted", "status": "completed"},
        {"step": 3, "name": "SEO Alt-Text", "desc": "Alt-Text embedded for accessibility & search", "status": "completed" if alt_text else "skipped"},
        {"step": 4, "name": "Telegram Approval", "desc": "Confirmed by authorized manager", "status": "completed"},
        {"step": 5, "name": "Social Channel Publication", "desc": f"Published: {', '.join(messages)}", "status": "completed" if overall_success else "failed"}
    ]

    log_entry = {
        "timestamp": now_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
        "success": overall_success,
        "topic": topic,
        "fb_post_id": fb_result,
        "ig_post_id": ig_result,
        "fb_url": fb_url,
        "ig_url": ig_url,
        "caption": caption,
        "media_link": image_link,
        "steps": steps,
        "message": " | ".join(messages)
    }
    publish_logs.insert(0, log_entry)
    save_publish_logs(publish_logs)
    return log_entry


def handle_telegram_callback(callback_data, callback_id, message_id, chat_id, user_first_name):
    """
    Processes the inline Approve / Reject button clicks from Telegram instantly.
    1. Immediately acknowledges the button click to Telegram (stops spinner/freeze).
    2. Immediately updates the UI card to 'Processing / Publishing...'.
    3. Runs the Meta publishing pipeline in a separate background thread.
    """
    config = get_config()
    token = config["telegram_token"]

    parts = callback_data.split(":", 1)
    if len(parts) != 2:
        return
    action, req_id = parts

    req = pending_approvals.get(req_id)
    if not req:
        # Check disk cache as backup in case memory reset
        fresh_cache = load_pending_approvals()
        req = fresh_cache.get(req_id)
        if req:
            pending_approvals[req_id] = req

    if not req:
        # Already handled or expired
        try:
            requests.post(f"https://api.telegram.org/bot{token}/answerCallbackQuery", json={
                "callback_query_id": callback_id,
                "text": "This request was already completed or expired.",
                "show_alert": True
            }, timeout=5)
        except Exception:
            pass
        return

    if req["status"] != "PENDING":
        try:
            requests.post(f"https://api.telegram.org/bot{token}/answerCallbackQuery", json={
                "callback_query_id": callback_id,
                "text": f"Already {req['status']}!",
                "show_alert": False
            }, timeout=5)
        except Exception:
            pass
        return

    if action in ["approve", "approve_a", "approve_b"]:
        chosen_option = "Option A" if action == "approve_a" else ("Option B" if action == "approve_b" else "Selected Option")
        caption_to_use = req.get("opt_a") if action == "approve_a" else (req.get("opt_b") if action == "approve_b" else req.get("caption"))
        if not caption_to_use:
            caption_to_use = req.get("caption") or req.get("opt_a")

        # Mark in-progress immediately so double-taps do NOT trigger duplicate publishes
        req["status"] = "PROCESSING"
        save_pending_approvals(pending_approvals)

        # 1. INSTANT ACKNOWLEDGMENT: Dismisses the Telegram loading clock instantly
        try:
            requests.post(f"https://api.telegram.org/bot{token}/answerCallbackQuery", json={
                "callback_query_id": callback_id,
                "text": f"🚀 {chosen_option} Selected! Publishing now...",
                "show_alert": False
            }, timeout=5)
        except Exception:
            pass

        # 2. INSTANT UI UPDATE: Remove buttons so user cannot click twice
        interim_msg = (
            f"⏳ *PUBLISHING {chosen_option.upper()}...*\n"
            f"👤 *Triggered by:* {user_first_name}\n"
            f"📌 *Topic:* {req['topic']}\n"
            f"📡 Uploading to Facebook & Instagram..."
        )
        try:
            requests.post(f"https://api.telegram.org/bot{token}/editMessageText", json={
                "chat_id": chat_id,
                "message_id": message_id,
                "text": interim_msg,
                "parse_mode": "Markdown",
                "reply_markup": json.dumps({"inline_keyboard": []})
            }, timeout=6)
        except Exception:
            pass

        # 3. BACKGROUND ASYNC PUBLISHER: Keeps polling loop free and non-blocking
        def _publish_worker():
            try:
                log_res = perform_actual_publishing(req["item"], caption_to_use, req["platforms"], alt_text=req.get("alt_text"))
                req["status"] = "APPROVED"
                save_pending_approvals(pending_approvals)

                destinations = []
                if log_res.get("fb_post_id"):
                    destinations.append(f"• *Facebook:* [View Post]({log_res['fb_url']}) (`{log_res['fb_post_id']}`)")
                if log_res.get("ig_post_id"):
                    ig_link_text = f"[View on Instagram]({log_res['ig_url']})" if log_res.get("ig_url") else f"`{log_res['ig_post_id']}`"
                    destinations.append(f"• *Instagram:* {ig_link_text}")

                dest_text = "\n".join(destinations) if destinations else f"_{log_res['message']}_"

                # Final update on the card
                status_msg = (
                    f"✅ *POST APPROVED ({chosen_option})*\n"
                    f"👤 *Approved by:* {user_first_name}\n"
                    f"📌 *Topic:* {req['topic']}\n"
                    f"⏰ *Time:* {datetime.datetime.now(IST).strftime('%Y-%m-%d %I:%M %p IST')}"
                )
                requests.post(f"https://api.telegram.org/bot{token}/editMessageText", json={
                    "chat_id": chat_id,
                    "message_id": message_id,
                    "text": status_msg,
                    "parse_mode": "Markdown",
                    "reply_markup": json.dumps({"inline_keyboard": []})
                }, timeout=10)

                # Send dedicated confirmation receipt with clickable links
                ack_text = (
                    f"🚀 *PUBLISHED SUCCESSFULLY!*\n\n"
                    f"📌 *Topic:* {req['topic']}\n"
                    f"🅰️/🅱️ *Variant:* {chosen_option}\n\n"
                    f"📍 *Posted To:*\n{dest_text}\n\n"
                    f"✨ Live on your channels now!"
                )
                requests.post(f"https://api.telegram.org/bot{token}/sendMessage", json={
                    "chat_id": chat_id,
                    "text": ack_text,
                    "parse_mode": "Markdown",
                    "disable_web_page_preview": False
                }, timeout=10)
            except Exception as e:
                print("Error in publish worker:", e)

        threading.Thread(target=_publish_worker, daemon=True).start()

    elif action == "reject":
        req["status"] = "REJECTED"
        save_pending_approvals(pending_approvals)

        try:
            requests.post(f"https://api.telegram.org/bot{token}/answerCallbackQuery", json={
                "callback_query_id": callback_id,
                "text": "❌ Post rejected. Publishing cancelled.",
                "show_alert": False
            }, timeout=5)
        except Exception:
            pass

        reject_msg = (
            f"❌ *POST REJECTED by {user_first_name}*\n\n"
            f"📌 *Topic:* {req['topic']}\n"
            f"Publishing was cancelled safely."
        )

        try:
            requests.post(f"https://api.telegram.org/bot{token}/editMessageText", json={
                "chat_id": chat_id,
                "message_id": message_id,
                "text": reject_msg,
                "parse_mode": "Markdown",
                "reply_markup": json.dumps({"inline_keyboard": []})
            }, timeout=6)
        except Exception:
            pass


def telegram_polling_worker():
    """
    Background worker that listens for Telegram button clicks (fast non-blocking polling).
    """
    last_update_id = 0
    # On start, flush any old updates so we don't process stale clicks
    try:
        config = get_config()
        token = config["telegram_token"]
        if token:
            flush_res = requests.get(f"https://api.telegram.org/bot{token}/getUpdates?offset=-1", timeout=8)
            if flush_res.status_code == 200:
                results = flush_res.json().get("result", [])
                if results:
                    last_update_id = results[-1]["update_id"]
    except Exception:
        pass

    while True:
        try:
            config = get_config()
            token = config["telegram_token"]
            if not token:
                time.sleep(4)
                continue

            url = f"https://api.telegram.org/bot{token}/getUpdates"
            params = {"timeout": 5, "offset": last_update_id + 1}
            res = requests.get(url, params=params, timeout=10)
            if res.status_code == 200:
                updates = res.json().get("result", [])
                for u in updates:
                    last_update_id = u["update_id"]
                    if "callback_query" in u:
                        cb = u["callback_query"]
                        cb_data = cb.get("data", "")
                        cb_id = cb.get("id")
                        msg = cb.get("message", {})
                        msg_id = msg.get("message_id")
                        c_id = msg.get("chat", {}).get("id")
                        from_user = cb.get("from", {}).get("first_name", "Admin")

                        # Dispatch callback handling in a worker thread so polling never freezes
                        threading.Thread(
                            target=handle_telegram_callback,
                            args=(cb_data, cb_id, msg_id, c_id, from_user),
                            daemon=True
                        ).start()
            time.sleep(0.3)
        except Exception as pe:
            time.sleep(1)


# Start Telegram polling thread in background
telegram_thread = threading.Thread(target=telegram_polling_worker, daemon=True)
telegram_thread.start()


def execute_daily_posting(forced_item=None, target_platforms=None, skip_telegram=False):
    """
    Publishing workflow:
    1. Looks up scheduled topic (matching forced_item, or items scheduled for today at current/closest time).
    2. Generates caption via Mistral AI adhering to the Rule Book.
    3. If Telegram is configured and skip_telegram is False: sends for Approval.
    4. Once approved via Telegram (or if skip_telegram is True), publishes to Meta.
    """
    global cached_calendar, publish_logs, pending_approvals
    now_ist = datetime.datetime.now(IST)
    today_str = now_ist.strftime("%Y-%m-%d")
    current_time_str = now_ist.strftime("%H:%M")

    target_item = forced_item
    if not target_item:
        # Always fetch fresh live data from Google Sheet so your edits reflect immediately
        fetch_sheet_calendar()
        
        # 1. Match candidates for today
        candidates = [item for item in cached_calendar if item.get("scheduled_date") == today_str]
        
        # 2. If multiple posts exist for today, pick the one matching the current minute time if set
        if candidates:
            # Check if any candidate matches current time
            matched_time = [c for c in candidates if c.get("scheduled_time") == current_time_str]
            if matched_time:
                target_item = matched_time[0]
            else:
                # If no exact time match, pick unposted / pending candidate or first candidate
                target_item = candidates[0]

    if not target_item:
        log_entry = {
            "timestamp": now_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
            "success": False,
            "topic": "No topic scheduled for today",
            "message": f"No calendar entry found matching scheduled date {today_str}."
        }
        publish_logs.insert(0, log_entry)
        return log_entry

    topic = target_item.get("topic")
    image_link = target_item.get("media_link")
    prompt_guidance = target_item.get("image_prompt", "")
    item_time = target_item.get("scheduled_time", "")

    platforms_str = target_item.get("platform", "").lower()
    if target_platforms:
        platforms = target_platforms
    else:
        platforms = []
        if "facebook" in platforms_str or not platforms_str:
            platforms.append("facebook")
        if "instagram" in platforms_str:
            platforms.append("instagram")
        if not platforms:
            platforms = ["facebook", "instagram"]

    # Track flow execution steps for the UI
    time_desc = f" at {item_time} IST" if item_time else ""
    steps = [
        {"step": 1, "name": "Content Ingestion", "desc": f"Matched topic '{topic}'{time_desc} from calendar", "status": "completed"}
    ]

    # Generate A/B caption variations & SEO Alt-Text
    opt_a, opt_b, err = generate_ai_caption_variations(topic, prompt_guidance)
    if err:
        steps.append({"step": 2, "name": "AI Caption Generation", "desc": f"Failed: {err}", "status": "failed"})
        log_entry = {
            "timestamp": now_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
            "success": False,
            "topic": topic,
            "steps": steps,
            "message": f"Failed generating AI captions: {err}"
        }
        publish_logs.insert(0, log_entry)
        return log_entry

    steps.append({"step": 2, "name": "AI Caption Generation", "desc": "Synthesized Option A & Option B variations adhering to Rule Book", "status": "completed"})

    # Generate SEO Alt-Text if image is attached
    if image_link:
        alt_text = generate_ai_alt_text(topic, prompt_guidance)
        steps.append({"step": 3, "name": "SEO Alt-Text", "desc": f"Generated image description for Meta discovery", "status": "completed"})
    else:
        alt_text = ""
        steps.append({"step": 3, "name": "SEO Alt-Text", "desc": "Skipped (no media attached)", "status": "skipped"})

    config = get_config()
    # If Telegram is configured and approval is requested:
    if config["telegram_token"] and config["telegram_chat_id"] and not skip_telegram:
        req_id = f"req_{int(time.time())}_{random.randint(100, 999)}"
        pending_approvals[req_id] = {
            "req_id": req_id,
            "item": target_item,
            "topic": topic,
            "scheduled_time": item_time,
            "caption": opt_a,
            "opt_a": opt_a,
            "opt_b": opt_b,
            "alt_text": alt_text,
            "media_link": image_link,
            "platforms": platforms,
            "has_photo": bool(image_link),
            "status": "PENDING",
            "created_at": now_ist.strftime("%Y-%m-%d %H:%M:%S IST")
        }
        save_pending_approvals(pending_approvals)

        tg_ok, tg_err = send_telegram_approval_request(req_id, topic, opt_a, opt_b, image_link, platforms, alt_text=alt_text)
        if tg_ok:
            steps.append({"step": 4, "name": "Telegram Approval Dispatch", "desc": f"Dispatched A/B cards + inline buttons to @Xzsgdbot", "status": "completed"})
            steps.append({"step": 5, "name": "Social Channel Publication", "desc": "Waiting for user click in Telegram (Option A / Option B)", "status": "waiting"})
            log_entry = {
                "timestamp": now_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
                "success": True,
                "topic": topic,
                "scheduled_time": item_time,
                "caption": f"🅰️ Option A:\n{opt_a}\n\n🅱️ Option B:\n{opt_b}",
                "alt_text": alt_text,
                "media_link": image_link,
                "steps": steps,
                "message": f"Sent Option A & Option B to Telegram for approval! Tap your chosen option in Telegram."
            }
            publish_logs.insert(0, log_entry)
            return log_entry
        else:
            steps.append({"step": 4, "name": "Telegram Approval Dispatch", "desc": f"Failed: {tg_err}", "status": "failed"})
            print("Telegram approval send error:", tg_err)

    # Direct publishing if Telegram is not configured or bypassed
    steps.append({"step": 4, "name": "Approval Bypass", "desc": "Direct publish mode requested", "status": "completed"})
    pub_res = perform_actual_publishing(target_item, opt_a, platforms, alt_text=alt_text)
    if pub_res.get("success"):
        steps.append({"step": 5, "name": "Social Channel Publication", "desc": f"Live on {', '.join(platforms).capitalize()}", "status": "completed"})
    else:
        steps.append({"step": 5, "name": "Social Channel Publication", "desc": f"Error: {pub_res.get('message')}", "status": "failed"})
    pub_res["steps"] = steps
    return pub_res


# Keep track of posts dispatched automatically by the minute scheduler to prevent re-triggering within the same minute
dispatched_sheet_jobs = set()

def check_and_dispatch_sheet_scheduled_posts():
    """
    Checks all calendar entries in the sheet every minute.
    If master automation is ON and post's scheduled_date matches today AND its scheduled_time matches current minute (IST),
    and the post toggle is not disabled, it automatically triggers the workflow.
    """
    try:
        auto_state = load_automation_state()
        if not auto_state.get("automation_enabled", True):
            return  # Master Automation is OFF

        now_ist = datetime.datetime.now(IST)
        today_str = now_ist.strftime("%Y-%m-%d")
        current_minute = now_ist.strftime("%H:%M")

        # Refresh sheet calendar cache
        fetch_sheet_calendar()

        disabled_map = auto_state.get("disabled_items", {})

        for idx, item in enumerate(cached_calendar):
            item_date = item.get("scheduled_date")
            item_time = item.get("scheduled_time")
            item_id = item.get("id")

            # Check if this item is toggled OFF individually
            if disabled_map.get(item_id) is False:
                continue

            # Check if this item has a specific scheduled time and matches right now
            if item_date == today_str and item_time == current_minute:
                job_key = f"{today_str}_{current_minute}_{idx}_{item.get('topic')}"
                if job_key not in dispatched_sheet_jobs:
                    dispatched_sheet_jobs.add(job_key)
                    print(f"⏰ [Scheduler] Triggering scheduled post for topic '{item.get('topic')}' at {current_minute} IST...")
                    threading.Thread(
                        target=execute_daily_posting,
                        args=(item, None, False),
                        daemon=True
                    ).start()
    except Exception as e:
        print("Error in minute scheduler check:", e)



scheduler = BackgroundScheduler(timezone=IST)


def reschedule_daily_job(time_str="09:00"):
    """
    Reschedules the fallback daily posting cron job with a new HH:MM (IST).
    """
    try:
        parts = time_str.strip().split(":")
        h = int(parts[0])
        m = int(parts[1]) if len(parts) > 1 else 0
        if scheduler.get_job("daily_social_poster"):
            scheduler.reschedule_job("daily_social_poster", trigger="cron", hour=h, minute=m)
        else:
            scheduler.add_job(func=execute_daily_posting, trigger="cron", hour=h, minute=m, id="daily_social_poster")
        return True, f"{h:02d}:{m:02d}"
    except Exception as e:
        print("Reschedule error:", e)
        return False, str(e)


# Initialize scheduler with saved fallback time
initial_time = get_config().get("daily_post_time", "09:00")
reschedule_daily_job(initial_time)

# Add minute-level sheet scheduler job to automatically dispatch posts at their specific sheet times
scheduler.add_job(func=check_and_dispatch_sheet_scheduled_posts, trigger="interval", minutes=1, id="sheet_minute_dispatcher")
scheduler.start()


# --- ROUTES ---

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/schedule/time", methods=["GET", "POST"])
def manage_schedule_time():
    """
    Get or update the automated daily posting time (HH:MM IST).
    """
    if request.method == "GET":
        cfg = get_config()
        job = scheduler.get_job("daily_social_poster")
        next_run = str(job.next_run_time) if job and hasattr(job, "next_run_time") else None
        auto_state = load_automation_state()
        return jsonify({
            "success": True,
            "daily_post_time": cfg.get("daily_post_time", "09:00"),
            "next_run_time": next_run,
            "automation_enabled": auto_state.get("automation_enabled", True)
        })

    if not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Authentication required. Please login first."}), 401

    data = request.get_json(silent=True) or {}
    new_time = data.get("time", "").strip()
    if not re.match(r"^\d{1,2}:\d{2}$", new_time):
        return jsonify({"success": False, "error": "Time must be in HH:MM format (24-hour)."}), 400

    ok, res = reschedule_daily_job(new_time)
    if ok:
        save_env_config({"DAILY_POST_TIME": res})
        job = scheduler.get_job("daily_social_poster")
        next_run = str(job.next_run_time) if job and hasattr(job, "next_run_time") else None
        auto_state = load_automation_state()
        return jsonify({
            "success": True,
            "message": f"Daily post schedule updated to {res} IST.",
            "daily_post_time": res,
            "next_run_time": next_run,
            "automation_enabled": auto_state.get("automation_enabled", True)
        })
    return jsonify({"success": False, "error": f"Failed to update schedule: {res}"}), 400


@app.route("/api/automation/status", methods=["GET"])
def get_automation_status():
    state = load_automation_state()
    return jsonify({
        "success": True,
        "automation_enabled": state.get("automation_enabled", True),
        "disabled_items": state.get("disabled_items", {})
    })


@app.route("/api/automation/toggle", methods=["POST"])
def toggle_master_automation():
    state = load_automation_state()
    data = request.get_json(silent=True) or {}
    if "enabled" in data:
        new_val = bool(data["enabled"])
    else:
        new_val = not state.get("automation_enabled", True)
    
    state["automation_enabled"] = new_val
    save_automation_state(state)
    return jsonify({
        "success": True,
        "automation_enabled": new_val,
        "message": f"Automation engine {'ACTIVATED (Watching Date & Time)' if new_val else 'PAUSED (All Triggers Disabled)'}."
    })


@app.route("/api/automation/toggle-item", methods=["POST"])
def toggle_item_automation():
    data = request.get_json(silent=True) or {}
    item_id = data.get("item_id")
    if not item_id:
        return jsonify({"success": False, "error": "Item ID required"}), 400
    
    state = load_automation_state()
    disabled_items = state.get("disabled_items", {})
    
    # Toggle individual item state
    current_enabled = disabled_items.get(item_id, True)
    new_enabled = not current_enabled if "enabled" not in data else bool(data["enabled"])
    
    disabled_items[item_id] = new_enabled
    state["disabled_items"] = disabled_items
    save_automation_state(state)
    
    return jsonify({
        "success": True,
        "item_id": item_id,
        "enabled": new_enabled,
        "message": f"Post automation {'enabled' if new_enabled else 'disabled'} for this schedule item."
    })



@app.route("/api/auth/status", methods=["GET"])
def auth_status():
    return jsonify({"logged_in": session.get("logged_in", False)})


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    config = get_config()
    if password == config["admin_password"]:
        session["logged_in"] = True
        return jsonify({"success": True, "message": "Logged in successfully."})
    return jsonify({"success": False, "error": "Invalid password."}), 401


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    session.pop("logged_in", None)
    return jsonify({"success": True, "message": "Logged out."})


@app.route("/api/credentials", methods=["GET", "POST"])
def manage_credentials():
    is_admin = session.get("logged_in", False)
    if request.method == "GET":
        cfg = get_config()
        if not is_admin:
            # Completely redacted for unauthenticated public viewers
            return jsonify({
                "is_admin": False,
                "meta_app_id": "••••••••••••",
                "meta_app_secret_masked": "••••••••",
                "facebook_page_id": "••••••••••••",
                "facebook_page_token_masked": "••••••••••••••••",
                "instagram_account_id": "••••••••••••",
                "mistral_api_key_masked": "••••••••••••",
                "google_sheet_url": "https://docs.google.com/spreadsheets/d/••••/export",
                "telegram_bot_token_masked": "••••••••••••",
                "telegram_chat_id": "••••••••"
            })

        masked_token = (cfg["page_token"][:10] + "..." + cfg["page_token"][-6:]) if len(cfg["page_token"]) > 20 else ""
        masked_secret = (cfg["app_secret"][:3] + "..." + cfg["app_secret"][-3:]) if len(cfg["app_secret"]) > 8 else ""
        masked_mistral = (cfg["mistral_key"][:6] + "..." + cfg["mistral_key"][-4:]) if len(cfg["mistral_key"]) > 14 else ""
        masked_tg_token = (cfg["telegram_token"][:8] + "..." + cfg["telegram_token"][-4:]) if len(cfg["telegram_token"]) > 16 else ""

        return jsonify({
            "is_admin": True,
            "meta_app_id": cfg["app_id"],
            "meta_app_secret_masked": masked_secret,
            "facebook_page_id": cfg["page_id"],
            "facebook_page_token_masked": masked_token,
            "instagram_account_id": cfg["instagram_id"],
            "mistral_api_key_masked": masked_mistral,
            "google_sheet_url": cfg["sheet_url"],
            "telegram_bot_token_masked": masked_tg_token,
            "telegram_chat_id": cfg["telegram_chat_id"]
        })

    if not is_admin:
        return jsonify({"success": False, "error": "Authentication required. Please login first."}), 401

    data = request.get_json(silent=True) or {}
    updates = {}
    if data.get("meta_app_id"):
        updates["META_APP_ID"] = data["meta_app_id"].strip()
    if data.get("meta_app_secret"):
        updates["META_APP_SECRET"] = data["meta_app_secret"].strip()
    if data.get("facebook_page_id"):
        updates["FACEBOOK_PAGE_ID"] = data["facebook_page_id"].strip()
    if data.get("facebook_page_token"):
        updates["FACEBOOK_PAGE_ACCESS_TOKEN"] = data["facebook_page_token"].strip()
    if data.get("instagram_account_id"):
        updates["INSTAGRAM_ACCOUNT_ID"] = data["instagram_account_id"].strip()
    if data.get("mistral_api_key"):
        updates["MISTRAL_API_KEY"] = data["mistral_api_key"].strip()
    if data.get("google_sheet_url"):
        updates["GOOGLE_SHEET_URL"] = data["google_sheet_url"].strip()
    if data.get("telegram_bot_token"):
        updates["TELEGRAM_BOT_TOKEN"] = data["telegram_bot_token"].strip()
    if data.get("telegram_chat_id"):
        updates["TELEGRAM_CHAT_ID"] = data["telegram_chat_id"].strip()
    if data.get("new_password"):
        updates["ADMIN_PASSWORD"] = data["new_password"].strip()

    if updates:
        save_env_config(updates)
        return jsonify({"success": True, "message": "Credentials updated successfully."})
    return jsonify({"success": False, "error": "No updates provided."}), 400


@app.route("/api/rulebook", methods=["GET", "POST"])
def manage_rulebook():
    if request.method == "GET":
        return jsonify({"prompt_rules": get_rulebook()})

    if not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Admin authentication required to edit rule book."}), 401

    data = request.get_json(silent=True) or {}
    new_rules = data.get("prompt_rules", "").strip()
    if not new_rules:
        return jsonify({"success": False, "error": "Rule book content cannot be empty."}), 400

    save_rulebook(new_rules)
    return jsonify({"success": True, "message": "Rule book updated successfully."})


@app.route("/api/calendar", methods=["GET"])
def get_calendar():
    items, err = fetch_sheet_calendar()
    now_ist = datetime.datetime.now(IST)
    today_str = now_ist.strftime("%Y-%m-%d")

    requested_date = request.args.get("date")
    requested_id = request.args.get("id")

    today_item = None
    if requested_id:
        for item in items:
            if item.get("id") == requested_id:
                today_item = item
                break

    if not today_item and requested_date:
        for item in items:
            if item.get("scheduled_date") == requested_date:
                today_item = item
                break

    if not today_item:
        for item in items:
            if item.get("scheduled_date") == today_str:
                today_item = item
                break

    # If still no item for today, pick the next upcoming or first available
    if not today_item and items:
        # Find earliest upcoming date >= today_str
        upcoming = [it for it in items if it.get("scheduled_date") and it.get("scheduled_date") >= today_str]
        today_item = upcoming[0] if upcoming else items[0]

    cfg = get_config()
    job = scheduler.get_job("daily_social_poster")
    next_run = str(job.next_run_time) if job and hasattr(job, "next_run_time") else None
    auto_state = load_automation_state()

    return jsonify({
        "success": True,
        "today_date": today_str,
        "selected_date": requested_date or (today_item.get("scheduled_date") if today_item else today_str),
        "today_item": today_item,
        "daily_post_time": cfg.get("daily_post_time", "09:00"),
        "next_run_time": next_run,
        "automation_enabled": auto_state.get("automation_enabled", True),
        "items": items,
        "error": err
    })



@app.route("/api/upload-sheet", methods=["POST"])
def upload_sheet():
    if not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Admin authentication required to upload calendar."}), 401
    global cached_calendar
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"success": False, "error": "Empty filename."}), 400

    try:
        filename = file.filename.lower()
        if filename.endswith(".csv"):
            df = pd.read_csv(file, skiprows=1)
        elif filename.endswith(".xlsx") or filename.endswith(".xls"):
            df = pd.read_excel(file, skiprows=1)
        else:
            return jsonify({"success": False, "error": "Please upload a .csv or .xlsx file."}), 400

        cached_calendar = parse_calendar_df(df)
        return jsonify({
            "success": True,
            "message": f"Successfully loaded {len(cached_calendar)} scheduled posts from uploaded file.",
            "items": cached_calendar
        })
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed parsing file: {str(e)}"}), 400


@app.route("/api/generate-preview", methods=["POST"])
def generate_preview():
    data = request.get_json(silent=True) or {}
    topic = data.get("topic")
    prompt_guidance = data.get("image_prompt", "")
    custom_rules = data.get("custom_rules")

    if not topic:
        return jsonify({"success": False, "error": "Topic is required."}), 400

    opt_a, opt_b, err = generate_ai_caption_variations(topic, prompt_guidance, custom_rules)
    if err:
        return jsonify({"success": False, "error": err}), 400

    alt_text = generate_ai_alt_text(topic, prompt_guidance)
    return jsonify({
        "success": True,
        "caption": opt_a,
        "opt_a": opt_a,
        "opt_b": opt_b,
        "alt_text": alt_text
    })


@app.route("/api/run-today", methods=["POST"])
def run_today():
    data = request.get_json(silent=True) or {}
    forced_item = data.get("item")
    platforms = data.get("platforms")
    skip_telegram = data.get("direct_post", False)

    # Direct publishing bypasses human approval, so require admin authorization
    if skip_telegram and not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Admin login required for direct publishing without Telegram approval."}), 401

    result = execute_daily_posting(forced_item, platforms, skip_telegram=skip_telegram)
    return jsonify(result)


@app.route("/api/check-connection", methods=["GET"])
def check_connection():
    config = get_config()
    page_id = config["page_id"]
    page_token = config["page_token"]
    ig_id = config["instagram_id"]
    tg_token = config["telegram_token"]

    # Facebook
    fb_name = None
    fb_ok = False
    if page_id and page_token:
        try:
            fb_res = requests.get(f"{GRAPH_API_BASE}/{page_id}?fields=id,name&access_token={page_token}", timeout=8)
            fb_data = fb_res.json()
            if fb_res.status_code == 200 and "id" in fb_data:
                fb_name = fb_data.get("name")
                fb_ok = True
        except Exception:
            pass

    # Instagram
    ig_name = None
    ig_user = None
    ig_ok = False
    if ig_id and page_token:
        try:
            ig_res = requests.get(f"{GRAPH_API_BASE}/{ig_id}?fields=id,username,name&access_token={page_token}", timeout=8)
            ig_data = ig_res.json()
            if ig_res.status_code == 200 and "id" in ig_data:
                ig_name = ig_data.get("name")
                ig_user = ig_data.get("username")
                ig_ok = True
        except Exception:
            pass

    # Telegram
    tg_ok = False
    tg_bot_name = None
    if tg_token:
        try:
            tg_res = requests.get(f"https://api.telegram.org/bot{tg_token}/getMe", timeout=8)
            tg_data = tg_res.json()
            if tg_res.status_code == 200 and tg_data.get("ok"):
                tg_ok = True
                tg_bot_name = tg_data.get("result", {}).get("username")
        except Exception:
            pass

    return jsonify({
        "success": True,
        "facebook": {"connected": fb_ok, "page_id": page_id, "page_name": fb_name},
        "instagram": {"connected": ig_ok, "account_id": ig_id, "username": ig_user, "name": ig_name},
        "telegram": {"connected": tg_ok, "bot_username": tg_bot_name}
    })


@app.route("/api/post-random", methods=["POST"])
def post_random():
    if not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Admin authentication required to perform live test posts."}), 401

    config = get_config()
    page_id = config["page_id"]
    page_token = config["page_token"]

    if not page_id or not page_token:
        return jsonify({"success": False, "error": "Missing credentials."}), 400

    selected_message = random.choice(TEST_MESSAGES)
    url = f"{GRAPH_API_BASE}/{page_id}/feed"
    payload = {"message": selected_message, "access_token": page_token}

    try:
        response = requests.post(url, data=payload, timeout=10)
        data = response.json()
        if response.status_code == 200 and "id" in data:
            return jsonify({
                "success": True,
                "post_id": data.get("id"),
                "published_message": selected_message,
                "message": "Post successfully published to Facebook Page feed!"
            })
        else:
            return jsonify({"success": False, "error": sanitize_meta_error(data)}), 400
    except requests.RequestException as e:
        return jsonify({"success": False, "error": f"Publishing error: {str(e)}"}), 500


@app.route("/api/logs", methods=["GET"])
def get_logs():
    return jsonify({"logs": publish_logs})


@app.route("/api/approvals", methods=["GET"])
def get_approvals():
    fresh_cache = load_pending_approvals()
    # Sort by created_at desc
    items = list(fresh_cache.values())
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"success": True, "approvals": items})


@app.route("/api/approvals/action", methods=["POST"])
def perform_approval_action():
    if not session.get("logged_in", False):
        return jsonify({"success": False, "error": "Admin login required to process approvals."}), 401

    data = request.get_json(silent=True) or {}
    req_id = data.get("req_id")
    action = data.get("action")  # "approve_a", "approve_b", "reject"
    custom_caption = data.get("caption")

    fresh_cache = load_pending_approvals()
    req = fresh_cache.get(req_id)
    if not req:
        return jsonify({"success": False, "error": "Approval request not found or expired."}), 404

    if req.get("status") != "PENDING":
        return jsonify({"success": False, "error": f"Request is already {req.get('status')}."}), 400

    if action in ["approve_a", "approve_b", "approve"]:
        chosen = "Option A" if action == "approve_a" else ("Option B" if action == "approve_b" else "Custom")
        cap = custom_caption or (req.get("opt_a") if action == "approve_a" else req.get("opt_b")) or req.get("caption")
        req["status"] = "APPROVED"
        save_pending_approvals(fresh_cache)

        # Execute publish asynchronously
        def _bg_publish():
            perform_actual_publishing(req["item"], cap, req["platforms"], alt_text=req.get("alt_text"))
        threading.Thread(target=_bg_publish, daemon=True).start()

        return jsonify({"success": True, "message": f"Approved {chosen}! Publishing queued to {', '.join(req['platforms'])}."})

    elif action == "reject":
        req["status"] = "REJECTED"
        save_pending_approvals(fresh_cache)
        return jsonify({"success": True, "message": "Post marked as rejected safely."})

    return jsonify({"success": False, "error": "Invalid action."}), 400


@app.route("/api/analytics", methods=["GET"])
def get_social_analytics():
    """
    Fetches real-time post engagement (Likes, Comments, Shares, Reactions)
    from Facebook Page and Instagram Business Account via Meta Graph API.
    """
    config = get_config()
    page_id = config.get("page_id")
    page_token = config.get("page_token")
    ig_id = config.get("instagram_id")

    fb_posts = []
    ig_posts = []
    fb_error = None
    ig_error = None

    # Fetch Facebook Page posts + likes + comments
    if page_id and page_token:
        try:
            fb_fields = "id,message,created_time,full_picture,permalink_url,reactions.summary(true),likes.summary(true),shares"
            fb_res = requests.get(
                f"{GRAPH_API_BASE}/{page_id}/posts",
                params={"fields": fb_fields, "limit": 25, "access_token": page_token},
                timeout=12
            )
            fb_json = fb_res.json()
            if fb_res.status_code == 200 and "data" in fb_json:
                for p in fb_json.get("data", []):
                    post_id = p.get("id")
                    reactions_cnt = p.get("reactions", {}).get("summary", {}).get("total_count", 0)
                    likes_cnt = p.get("likes", {}).get("summary", {}).get("total_count", 0)
                    total_fb_engagement = max(reactions_cnt, likes_cnt)
                    shares_cnt = p.get("shares", {}).get("count", 0)

                    # Gracefully attempt comments retrieval without failing the post
                    comments_cnt = 0
                    top_comments = []
                    try:
                        c_res = requests.get(
                            f"{GRAPH_API_BASE}/{post_id}/comments",
                            params={"summary": "true", "limit": 5, "access_token": page_token},
                            timeout=4
                        )
                        if c_res.status_code == 200:
                            c_json = c_res.json()
                            comments_cnt = c_json.get("summary", {}).get("total_count", len(c_json.get("data", [])))
                            for c in c_json.get("data", []):
                                sender = c.get("from", {}).get("name") or "User"
                                msg = c.get("message", "")
                                if msg:
                                    top_comments.append({"from": sender, "text": msg})
                    except Exception:
                        pass

                    fb_posts.append({
                        "id": post_id,
                        "platform": "facebook",
                        "message": p.get("message", "") or "No text caption",
                        "created_time": p.get("created_time"),
                        "image_url": p.get("full_picture"),
                        "permalink": p.get("permalink_url") or f"https://www.facebook.com/{post_id}",
                        "likes": total_fb_engagement,
                        "comments": comments_cnt,
                        "shares": shares_cnt,
                        "recent_comments": top_comments
                    })
            else:
                fb_error = sanitize_meta_error(fb_json)
        except Exception as e:
            fb_error = str(e)
    else:
        fb_error = "Facebook credentials not configured in .env"

    # Fetch Instagram Business media + likes + comments
    if ig_id and page_token:
        try:
            ig_fields = "id,caption,media_type,media_url,thumbnail_url,permalink,timestamp,like_count,comments_count,comments{text,username,timestamp}"
            ig_res = requests.get(
                f"{GRAPH_API_BASE}/{ig_id}/media",
                params={"fields": ig_fields, "limit": 15, "access_token": page_token},
                timeout=12
            )
            ig_json = ig_res.json()
            if ig_res.status_code == 200 and "data" in ig_json:
                for m in ig_json.get("data", []):
                    top_comments = []
                    for c in m.get("comments", {}).get("data", [])[:3]:
                        top_comments.append({
                            "from": c.get("username", "User"),
                            "text": c.get("text", "")
                        })

                    ig_posts.append({
                        "id": m.get("id"),
                        "platform": "instagram",
                        "message": m.get("caption", "") or "No caption",
                        "created_time": m.get("timestamp"),
                        "image_url": m.get("media_url") or m.get("thumbnail_url"),
                        "permalink": m.get("permalink"),
                        "likes": m.get("like_count", 0),
                        "comments": m.get("comments_count", 0),
                        "shares": 0,
                        "recent_comments": top_comments
                    })
            else:
                ig_error = sanitize_meta_error(ig_json)
        except Exception as e:
            ig_error = str(e)
    else:
        ig_error = "Instagram Account ID or Page Access Token not configured in .env"

    # Aggregate metrics
    total_fb_likes = sum(p["likes"] for p in fb_posts)
    total_fb_comments = sum(p["comments"] for p in fb_posts)
    total_ig_likes = sum(p["likes"] for p in ig_posts)
    total_ig_comments = sum(p["comments"] for p in ig_posts)

    all_posts = sorted(fb_posts + ig_posts, key=lambda x: x.get("created_time") or "", reverse=True)

    return jsonify({
        "success": True,
        "summary": {
            "total_posts": len(all_posts),
            "total_likes": total_fb_likes + total_ig_likes,
            "total_comments": total_fb_comments + total_ig_comments,
            "facebook": {
                "posts_count": len(fb_posts),
                "likes": total_fb_likes,
                "comments": total_fb_comments,
                "error": fb_error
            },
            "instagram": {
                "posts_count": len(ig_posts),
                "likes": total_ig_likes,
                "comments": total_ig_comments,
                "error": ig_error
            }
        },
        "posts": all_posts
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

