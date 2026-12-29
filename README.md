# Social Media Automation (MST Blockchain)

Multi-profile, AI-powered social media research, generation, approval, and publishing platform built with **Flask**, **OpenAI (`gpt-6.3-astra` & `gpt-image-2.6-sunburst`)**, **OpenAI Web Search**, **Google Sheets**, **Telegram (multi-bot)**, **Meta Graph API**, and **LinkedIn API**.

---

## Core Features

- **5-Profile Isolated Workspace:** Supports independent profiles (`pratham`, `rahul`, `ashish`, `user4`, `user5`) with per-user login (`bcrypt`), locked sessions, encrypted credentials (`user_store.py` + Fernet), separate voice/rules (`user_profiles/<id>.json`), separate Google Sheets, separate generated image folders (`static/generated/<id>/`), and strict `profile_id` routing across all FB/IG/LI publish & approval paths.
- **Admin Control Center:** Admin-only dashboard panel to **monitor, start, or stop all users** (individually or via Start All / Stop All), view enabled channels, connection readiness, pending approvals, published counts, and last activity — strictly blocked (`403`) for normal users:
  - `GET /api/admin/overview` — Secret-free status snapshot across all profiles (flags shared Google Sheets).
  - `POST /api/admin/users/<profile_id>/toggle` — Start/stop automation, toggle AI image gen, toggle `Auto-Topic`, or toggle `FB/IG/LI` channels for one profile.
  - `POST /api/admin/users/<profile_id>/run-auto-topic` — Trigger on-demand Auto-Topic web research (90-day / 3-month no-repeat check) → Telegram approval draft.
  - `POST /api/admin/users/<profile_id>/sheet` — Assign or clear a user's dedicated encrypted Google Sheet URL.
  - `POST /api/admin/users/<profile_id>/sync-sheet` — Force-sync one user's Google Sheet calendar.
  - `POST /api/admin/users/toggle-all` — Start or stop automation across all profiles.
- **Auto-Topic Discovery (Hands-Free):** Optional per-user daily job with a **customizable IST time per user** (default **`08:30 IST`**, editable in both the Admin Control Center and each user's Automation tab). Checks if today's Google Sheet is empty, runs OpenAI Web Search across diverse domains, skips any topic already posted/rejected/pending by that user in the last **90 days (3 months)**, builds a grounded brief, and sends the draft to that user's Telegram for human approval. When **Auto-Topic Discovery** is ON, clicking **Run Flow Now** (`/api/run-today` with no explicit calendar item) **always runs a fresh topic web search first** before generating captions, media, and sending to Telegram (checking that at least one channel is selected first). On major events (`events_calendar.json`: **New Year's Day, Republic Day, Independence Day, Diwali, Christmas**), it automatically steers research toward a relevant tech/AI/FinTech/Web3 angle.
- **Trend & News Research (`trend_research.py`):** Uses **OpenAI Web Search** (Responses API, `gpt-6.3-astra`) to discover recent trends across the **full modern tech spectrum** (AI, Agentic AI, Cybersecurity, Cloud, Semiconductors, Quantum, Robotics, SaaS, Startups, Tech Policy, Digital Identity, FinTech, Payments, Blockchain, Web3 & RWA — avoiding repetitive domains). Scores every candidate on **Freshness, Credibility, Industry Relevance, and Audience Interest**, selects the top topics, extracts verified facts + citation links, and persists reports per profile in `trend_reports/<id>.json`.
  - `GET /api/trends` — Load latest saved trend report for the active profile.
  - `POST /api/trends/research` — Run live OpenAI Web Search + Topic Analysis.
  - `POST /api/trends/brief` — Format a selected topic into a strictly grounded caption brief.
- **AI Caption Engine (`gpt-6.3-astra`):** Generates platform-specific **Facebook**, **Instagram**, and **LinkedIn** captions (enabled channels only) with rotating formats (`story`, `contrarian take`, `short list`, `lesson learned`, `myth vs reality`), deduplication against the last 5 captions, banned-word filtering, **automatic OpenAI Web Search fact-checking** for plain sheet topics, and strict zero-hallucination rules (never invents facts, numbers, dates, or launches).
- **Editorial AI Image Generator (`gpt-image-2.6-sunburst`):** Generates topic-matched, executive real-world visuals when `Media Link` is missing, rotating across **6 distinct layout, typography, and accent presets** (never repeating the last 3 layouts).
- **Anti-Slop, Editorial Hard-Limits & Zero-Plagiarism Engine (`human_quality.py`):** Scores every LinkedIn draft locally (zero API cost) for **hard editorial limits** (`90–120` body words, strictly `3` hashtags, `4–6` grouped paragraphs / max `8`, zero opening questions, max `1` closing choice question, max `3` list items, named primary source + date required, no vague attribution, no tacked-on seasonal greetings), **per-profile phrase & 10-post structure rotation** (blocks stock `"I'd..."`, `"What interests me..."`, `"Consider a..."` phrases; Myth/Reality max once in 10 posts), **consistent UK/US spelling** across both text & hashtags, **pillar alignment** (e.g. India / e-governance / enterprise blockchain / AI agents for `rahul`), and **originality** (6+ word verbatim span & 4-gram overlap against both the source brief and last 10 posts). Drafts failing any rule run up to **2 targeted rewrite passes**, Telegram approval displays **`Originality % · Human % · words · #`**, and both single-image and carousel generators enforce **anti-CGI documentary photography rules**.
- **Hybrid AI Cover Carousel Engine (`carousel_engine.py`):** Turns any topic into a **5-slide LinkedIn PDF carousel + 5 Instagram `4:5` PNG slides + preview strip**. Generates **1 text-free AI cover photo** (`low`/`medium`/`high`), automatically extracts its dominant color theme, and **reuses that single photo across all 5 magazine-grade slides** with tight mobile-first copy, accent-highlighted headlines, top progress bar, split editorial photo crop (Slide 2), blurred photo + connected vector timeline (Slide 3), Swiss Split `OLD APPROACH` vs `MODERN STANDARD` layout (Slide 4), and cinematic photo bookend CTA (Slide 5) — zero extra API cost, no MST logo:
  - `GET /api/carousel/list` — List recent carousels for the active profile.
  - `POST /api/carousel/generate` — Generate a new auto-themed Hybrid Carousel (PDF + PNGs).
  - `POST /api/automation/post-format` — Per-user **manual (`Single Image` / `Carousel`) or `Weekly Schedule`** (`Mon–Sun` carousel days picker). When a post runs in `carousel` mode, `execute_daily_posting()` auto-generates the 5-slide hybrid carousel (no MST logo), Telegram approval dispatches the **swipeable slide album (`sendMediaGroup`)** before the caption approval card (without the PDF attachment), and LinkedIn publishes **`carousel.pdf` as a native swipeable Document Carousel** via `/rest/documents` + `/rest/posts` (using `LINKEDIN_API_VERSION`, default `202610` — never uploading the `preview_strip.png` contact sheet).
- **Google Sheets Scheduler (IST):** Syncs live from each profile's Google Sheet (or `.xlsx`/`.csv` upload) and dispatches posts at each row's exact `Scheduled at (IST)` time.
- **Dedicated Multi-Bot Telegram Approvals:** Supports a **separate Telegram bot token and comma-separated chat IDs per profile** (e.g. user + Admin sync). Each bot runs in its own dedicated long-polling thread for instant **Approve & Publish**, **Reject**, and **Regenerate Caption & Image** responses with `409 Conflict` detection.
- **Automatic Data Retention Cleanup:** Runs on startup and daily at **`03:30 IST`** — auto-deletes topic/log records older than **6 months (`180` days)** and generated images older than **3 months (`90` days)** while keeping metadata and brand assets intact.
- **Modern UI:** Features custom black brand logo (`static/brand-logo-black.png`), clean Studio view, and GPU-accelerated **3D tile fall-and-turn → assemble** tab transitions.
- **Comment-to-DM Auto-Engager & Sentiment Analysis:** Background comment engagement for Facebook/Instagram plus the independent `sentiment_analysis/` module.
- **Hardened Security:** Rate-limited auth, `bcrypt` passwords, Fernet-encrypted DB credentials, CSRF/CORS origin checks, SSRF URL validation, XSS sanitization, `noindex`/`nofollow` headers, and `robots.txt`.

---

## Local Setup (Windows PowerShell)

```powershell
# 1. Create & activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables
Copy-Item .env.example .env
# Fill in your API keys, profile credentials, and Telegram bots in .env

# 4. Run the server (development)
python app.py
```

Open **`http://127.0.0.1:5000`** in your browser.

---

## Quick Cloudflare Tunnel (Testing)

```powershell
cloudflared tunnel --url http://localhost:5000
```

If publishing to **Instagram**, copy the `https://....trycloudflare.com` URL into `PUBLIC_BASE_URL` in `.env` and restart the server (LinkedIn & Facebook upload image bytes directly and don't require it).

---

## Production & AWS EC2 Deployment

### 1. Environment Variables
Never commit `.env`, `.fernet_key`, `.flask_secret`, or `user_settings.db` (all excluded via `.gitignore`). Copy `.env.example` to `.env` on your server and set:
- `ADMIN_PASSWORD`, per-user `*_LOGIN_PASSWORD` (strong passwords)
- `FLASK_SECRET_KEY` (fixed random hex secret so logins survive restarts)
- `FERNET_KEY` (fixed key for encrypted `user_settings.db`)
- `PUBLIC_BASE_URL=https://yourdomain.com`
- `OPENAI_API_KEY`, `OPENAI_MODEL=gpt-6.3-astra`, `OPENAI_IMAGE_MODEL=gpt-image-2.6-sunburst`
- Per-profile `*_GOOGLE_SHEET_URL`, `*_TELEGRAM_BOT_TOKEN`, `*_TELEGRAM_CHAT_ID`, and social tokens
- `TOPIC_RETENTION_DAYS=180` (6 months), `IMAGE_RETENTION_DAYS=90` (3 months)

### 2. Run with 1 Worker (Important)
Always run with **1 worker** so `APScheduler` and Telegram polling threads never run twice or trigger `409 Conflict`:

- **Linux / AWS EC2:**
  ```bash
  pip install gunicorn
  gunicorn -w 1 --threads 8 -b 0.0.0.0:5000 app:app
  ```
- **Windows:**
  ```powershell
  pip install waitress
  waitress-serve --host=0.0.0.0 --port=5000 app:app
  ```
- **Docker Compose:**
  ```bash
  docker compose up -d --build
  ```

> **Note:** Never run your local laptop and a hosted server using the **same** Telegram bot token simultaneously — Telegram allows only one `getUpdates` poller per bot token.
