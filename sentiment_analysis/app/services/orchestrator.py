import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from sqlalchemy.orm import Session
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
import time
from sentiment_analysis.app.collectors.apify_client import SocialDataCollector
from sentiment_analysis.app.processors.text_cleaner import TextCleaner
from sentiment_analysis.app.agents.sentiment_analyzer import SentimentAnalyzer
from sentiment_analysis.app.agents.semantic_analyzer import SemanticAnalyzer
from sentiment_analysis.app.database.models import SocialData, SemanticData
import threading
_db_lock = threading.Lock()
_sentiment_analyzer_singleton = None
_analyzer_lock = threading.Lock()
from datetime import datetime
print(">>> OrchestratorService loaded – deletes disabled <<<")

logger = logging.getLogger(__name__)

def _parse_posted_at(val):
    if not val:
        return datetime.utcnow()
    try:
        import pandas as pd
        dt = pd.to_datetime(val)
        return dt.to_pydatetime().replace(tzinfo=None) if hasattr(dt, 'to_pydatetime') else datetime.utcnow()
    except Exception:
        return datetime.utcnow()

class OrchestratorService:
    def __init__(self, db: Session):
        global _sentiment_analyzer_singleton
        self.db = db
        self.collector = SocialDataCollector()
        self.cleaner = TextCleaner()
        with _analyzer_lock:
            if _sentiment_analyzer_singleton is None:
                _sentiment_analyzer_singleton = SentimentAnalyzer()
        self.sentiment_analyzer = _sentiment_analyzer_singleton
        self.semantic_analyzer = SemanticAnalyzer()

    def run_pipeline(self, keywords: list[str], max_items: int = 50):
        logger.info(f"Starting pipeline for keywords: {keywords}")
        # Clear previous data for demo purposes to ensure full-year coverage (disabled to avoid DB lock)
# self.db.execute(text('DELETE FROM semantic_data'))
# self.db.execute(text('DELETE FROM social_data'))
# self.db.commit()
        # self.db.execute(text('DELETE FROM semantic_data'))
# self.db.execute(text('DELETE FROM social_data'))
# self.db.commit()

        # 1. Collect Data in parallel across all platforms
        raw_items = []
        fetchers = [
            ("YouTube", lambda: self.collector.fetch_youtube_comments(keywords, max_items)),
            ("Facebook", lambda: self.collector.fetch_facebook_comments(keywords, max_items)),
            ("Twitter", lambda: self.collector.fetch_twitter_tweets(keywords, max_items)),
            ("Instagram", lambda: self.collector.fetch_instagram_posts(keywords, max_items)),
            ("LinkedIn", lambda: self.collector.fetch_linkedin_posts(keywords, max_items)),
            ("Google", lambda: self.collector.fetch_google_posts(keywords, max_items)),
        ]
        with ThreadPoolExecutor(max_workers=len(fetchers)) as pool:
            future_map = {pool.submit(fn): name for name, fn in fetchers}
            for fut in as_completed(future_map):
                name = future_map[fut]
                try:
                    items = fut.result()
                    if items:
                        raw_items.extend(items)
                        logger.info(f"Successfully collected {len(items)} items from {name}")
                except Exception as e:
                    logger.warning(f"Error fetching {name} data: {e}")

        platforms = [item.get('platform') for item in raw_items]
        logger.info(f"Total collected {len(raw_items)} items with platforms: {set(platforms)}")
            
        if not raw_items:
            logger.warning("No items collected")
            return {"status": "no data", "processed": 0}
            
        processed_count = 0
        for item in raw_items:
            source_id = item.get("source_id")
            
            # Check if exists
            existing = self.db.query(SocialData).filter(SocialData.source_id == source_id).first()
            if existing:
                continue
                
            raw_content = item.get("content", "")
            
            # 2. Clean text
            cleaned_content = self.cleaner.clean_text(raw_content)
            
            # 3. Analyze sentiment
            sentiment_result = self.sentiment_analyzer.analyze(cleaned_content)
            
            # 4. Extract topics/hashtags
            hashtags = self.cleaner.extract_hashtags(raw_content)
            topics = self.cleaner.extract_topics(cleaned_content)
            
            # 5. Save to DB
            social_data = SocialData(
                platform=item.get("platform"),
                source_id=source_id,
                content=raw_content,
                cleaned_content=cleaned_content,
                author=item.get("author"),
                author_profile_url=item.get("author_profile_url") or (
                    f"https://www.youtube.com/channel/{item.get('author', 'unknown')}" if item.get("platform") == "youtube"
                    else f"https://www.facebook.com/{item.get('author', 'unknown')}" if item.get("platform") == "facebook"
                    else f"https://twitter.com/{item.get('author', 'unknown')}" if item.get("platform") == "twitter"
                    else f"https://www.instagram.com/{item.get('author', 'unknown')}" if item.get("platform") == "instagram"
                    else f"https://www.linkedin.com/in/{item.get('author', 'unknown')}" if item.get("platform") == "linkedin"
                    else None
                ),
                source_url=item.get("source_url"),
                sentiment=sentiment_result["sentiment"],
                sentiment_score=sentiment_result["score"],
                topics=",".join(topics),
                hashtags=",".join(hashtags),
                likes=item.get("likes", 0),
                posted_at=_parse_posted_at(item.get("posted_at"))
            )
            
                        # Thread-safe DB insert with retry (inner lock already held, but keep retry logic)
            retry_attempts = 3
            for attempt in range(1, retry_attempts + 1):
                try:
                    self.db.add(social_data)
                    self.db.flush()  # Ensure we have social_data.id
                    # Commit each insert to avoid lock and ensure persistence
                    self.db.commit()
                    break
                except OperationalError as e:
                    self.db.rollback()
                    if attempt == retry_attempts:
                        logger.error(f"DB insert failed after {retry_attempts} attempts: {e}")
                        raise
                    else:
                        logger.warning(f"DB lock detected (attempt {attempt}), retrying...")
                        time.sleep(1)
            
            # 6. Analyze Semantics (with duplicate guard)
            semantic_result = self.semantic_analyzer.analyze(cleaned_content)
            # Check for existing SemanticData for this SocialData id
            existing_sem = self.db.query(SemanticData).filter(SemanticData.social_data_id == social_data.id).first()
            if not existing_sem:
                topic_val = str(semantic_result.get("topic") or "")
                keywords_val = ", ".join(semantic_result.get("keywords")) if isinstance(semantic_result.get("keywords"), list) else str(semantic_result.get("keywords") or "")
                entities_val = ", ".join(semantic_result.get("entities")) if isinstance(semantic_result.get("entities"), list) else str(semantic_result.get("entities") or "")
                intent_val = str(semantic_result.get("intent") or "")
                aspect_val = str(semantic_result.get("aspect") or "")
                context_val = str(semantic_result.get("context_meaning") or "")
                summary_val = str(semantic_result.get("summary") or "")

                semantic_data = SemanticData(
                    social_data_id=int(social_data.id),
                    topic=topic_val,
                    keywords=keywords_val,
                    entities=entities_val,
                    intent=intent_val,
                    aspect=aspect_val,
                    context_meaning=context_val,
                    summary=summary_val,
                )
                self.db.add(semantic_data)
                self.db.commit()
            else:
                logger.info(f"SemanticData already exists for social_data_id {social_data.id}, skipping.")
            
            processed_count += 1
            
        self.db.commit()
        logger.info(f"Pipeline finished. Processed and saved {processed_count} new items.")
        return {"status": "success", "processed": processed_count}
