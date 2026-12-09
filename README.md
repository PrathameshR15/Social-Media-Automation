# Social Media Automation (MST Blockchain)

Autonomous AI-powered social media publishing, approval, and comment engagement platform built with **Flask**, **OpenAI (`gpt-6.1-sol` & `gpt-image-2.6-flare`)**, **Google Sheets**, **Telegram**, **Meta Graph API**, and **LinkedIn API**.

---

## Core Features

- **AI Caption & Vision Engine:** Generates platform-tailored **Facebook**, **Instagram**, and **LinkedIn** captions in the **MST Blockchain** brand voice (`#BuildOnMST`) using OpenAI (`gpt-6.1-sol`), reading both the sheet topic and attached Google Drive images.
- **Conditional AI Image Generation:** Automatically generates a visual via `gpt-image-2.6-flare` (matching the topic & caption) **only when the Google Sheet `Media Link` is missing**, and stages it on Meta CDN for Instagram compatibility.
- **Google Sheets Scheduler (IST):** Syncs live from Google Sheets (or `.xlsx`/`.csv` upload) and dispatches posts at each row's exact `Scheduled at (IST)` time.
- **Telegram Approval Workflow:** Sends the post image and all 3 platform captions (Facebook, Instagram, LinkedIn) to Telegram with **`Approve & Publish`** and **`Reject`** buttons.
- **Multi-Platform Publishing & Analytics:** Publishes directly to **Facebook Page**, **Instagram Business**, and **LinkedIn**, and tracks real-time likes, comments, and shares.
- **Comment-to-DM Auto-Engager:** Background worker monitors Facebook & Instagram comments, posts public replies, and sends private DMs on keyword match.
- **Hardened Security:** Admin session auth with rate limiting, constant-time password verification, CSRF/CORS origin checks, SSRF URL validation, XSS sanitization, and HTTP security headers.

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
# Fill in your API keys and credentials in .env

# 4. Run the server
python app.py
```

Open **`http://127.0.0.1:5000`** in your browser.

---

## Docker & AWS EC2 Deployment

### 1. Required `.env` Variables
Never commit `.env` to Git (already excluded via `.gitignore`). Create `.env` on your EC2 server using `.env.example`:

```env
META_APP_ID=
META_APP_SECRET=
FACEBOOK_PAGE_ID=
FACEBOOK_PAGE_ACCESS_TOKEN=
INSTAGRAM_ACCOUNT_ID=
OPENAI_API_KEY=
OPENAI_MODEL=gpt-6.1-sol
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
LINKEDIN_ACCESS_TOKEN=
GOOGLE_SHEET_URL=
ADMIN_PASSWORD=YourStrongPasswordHere
FLASK_SECRET_KEY=YourRandomHexSecretKey
ALLOWED_ORIGINS=http://YOUR_EC2_IP:5000
```

### 2. Build & Start with Docker Compose
The included `Dockerfile` runs Gunicorn with `--workers 1 --threads 4` so `APScheduler` and Telegram polling run cleanly in a single worker without duplicate triggers, and `docker-compose.yml` persists logs and approvals in `./data:/app/data`.

```bash
# Open port 5000 (or 80/443 behind Nginx) in your EC2 Security Group
docker compose up -d --build
```

### 3. Updating Credentials After Deployment
```bash
nano .env
docker compose up -d
```
