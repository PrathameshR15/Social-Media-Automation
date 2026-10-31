# Masterstroke Social Studio (Facebook & Instagram Automation)

Automated multi-platform content publishing system:
- **AI Caption Generation**: Powered by Mistral AI with customized rule book prompts.
- **Content Calendar**: Google Sheet auto-sync and local `.xlsx` / `.csv` upload.
- **Publishing Destinations**: Facebook Page and Instagram Business / Creator feed.
- **Scheduler**: Daily automated background scheduler (`APScheduler`) at 09:00 AM IST.

---

## 🔒 Production Security & Deployment Checklist

When deploying to production (VPS, AWS, DigitalOcean, Render, Railway, Heroku, etc.), follow these essential security rules:

### 1. Never Commit `.env` to Git
- Your `.gitignore` file is already configured to ignore `.env`.
- Always verify before running `git commit`:
  ```bash
  git status
  ```
  Ensure `.env` is listed under untracked / ignored files, never staged.

### 2. Environment Variables in Production Platforms
Instead of copying `.env` files onto production servers:
- Set environment variables directly in your cloud hosting provider's dashboard (e.g. **Render Environment Variables**, **Heroku Config Vars**, **AWS Parameter Store / Secrets Manager**).
- Required variables:
  ```env
  META_APP_ID=
  META_APP_SECRET=
  FACEBOOK_PAGE_ID=
  FACEBOOK_PAGE_ACCESS_TOKEN=
  INSTAGRAM_ACCOUNT_ID=
  MISTRAL_API_KEY=
  GOOGLE_SHEET_URL=
  ADMIN_PASSWORD=
  FLASK_SECRET_KEY=
  ```

### 3. Change Default Admin Password
- The default admin password in local development is `admin123`.
- In production, set a strong, random password via the environment variable:
  ```env
  ADMIN_PASSWORD=YourStrongRandomPasswordHere!
  FLASK_SECRET_KEY=GenerateAStrongRandomSecretKey
  ```

### 4. Enable HTTPS
- Never deploy an application transmitting API keys or login credentials over unencrypted HTTP.
- Use a reverse proxy (e.g., NGINX with Let's Encrypt SSL/TLS) or cloud platforms that provide free automated SSL certificates.

### 5. Production WSGI Server
- Do not run `python app.py` in production (it uses Flask's single-threaded development server).
- Use a production WSGI server such as **Gunicorn** or **Waitress**:
  ```bash
  # Linux
  gunicorn -w 2 -b 0.0.0.0:5000 app:app

  # Windows
  waitress-serve --port=5000 app:app
  ```

---

## 🚀 Local Setup & Installation (Windows PowerShell)

```powershell
# 1. Create a virtual environment
python -m venv venv

# 2. Activate the virtual environment
.\venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure .env
Copy-Item .env.example .env
# Fill in your credentials in .env

# 5. Start the local server
python app.py
```

Open in your browser:
**http://127.0.0.1:5000**
