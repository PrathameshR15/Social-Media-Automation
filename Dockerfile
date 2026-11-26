FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Kolkata \
    PORT=5000

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY app.py .
COPY templates/ ./templates/
COPY automation_state.json .
COPY lead_magnet_settings.json .
COPY rulebook.json .

EXPOSE 5000

# IMPORTANT: Use 1 worker (--workers 1) with threads (--threads 4) so APScheduler
# and Telegram polling run once without duplicate posts or 409 conflicts.
CMD ["gunicorn", "--workers", "1", "--threads", "4", "--timeout", "120", "--bind", "0.0.0.0:5000", "app:app"]
