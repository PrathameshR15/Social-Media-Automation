import logging
import random
from datetime import datetime, timedelta
from typing import List

# Optional external libraries; they may need to be installed by the user.
try:
    from youtube_comment_scraper import YoutubeCommentScraper
except Exception:
    YoutubeCommentScraper = None

try:
    from facebook_scraper import get_posts
except Exception:
    get_posts = None

try:
    import snscrape.modules.twitter as sntwitter
except Exception:
    sntwitter = None

try:
    import instaloader
except Exception:
    instaloader = None

import feedparser

logger = logging.getLogger(__name__)


class SocialDataCollector:
    """Alternative scraper implementation that mirrors the Apify interface.
    Each method returns a list of dicts with keys matching the DB schema.
    """

    def __init__(self):
        self.yt_scraper = YoutubeCommentScraper() if YoutubeCommentScraper else None
        self.insta_loader = instaloader.Instaloader() if instaloader else None

    # Helper to build a standardized record dict
    def _make_record(
        self,
        platform: str,
        source_id: str,
        content: str,
        author: str,
        author_profile_url: str | None = None,
        source_url: str | None = None,
        likes: int = 0,
        posted_at: datetime | None = None,
    ) -> dict:
        return {
            "platform": platform,
            "source_id": source_id,
            "content": content,
            "author": author,
            "author_profile_url": author_profile_url,
            "source_url": source_url,
            "likes": likes,
            "posted_at": posted_at.isoformat() if posted_at else datetime.utcnow().isoformat(),
        }

    # ---------------------------------------------------------------------
    # YouTube – public comment scraper (youtube-comment-scraper)
    # ---------------------------------------------------------------------
    def fetch_youtube_comments(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        results: List[dict] = []
        if not self.yt_scraper:
            logger.warning("youtube-comment-scraper not available – returning empty list.")
            return results
        for query in search_queries:
            try:
                comments = self.yt_scraper.get_comments(video_id=query, max_comments=max_items)
                for c in comments:
                    results.append(
                        self._make_record(
                            platform="youtube",
                            source_id=c.get("comment_id") or str(random.randint(1, 1_000_000)),
                            content=c.get("text", ""),
                            author=c.get("author", {}).get("name", "youtube_user"),
                            author_profile_url=c.get("author", {}).get("channelUrl"),
                            source_url=c.get("comment_url"),
                            likes=c.get("likes", 0),
                            posted_at=datetime.fromtimestamp(c.get("time", datetime.utcnow().timestamp())),
                        )
                    )
            except Exception as e:
                logger.error(f"YouTube scraper failed for query {query}: {e}")
                continue
        return results

    # ---------------------------------------------------------------------
    # Facebook – public page scraper (facebook-scraper)
    # ---------------------------------------------------------------------
    def fetch_facebook_comments(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        results: List[dict] = []
        if not get_posts:
            logger.warning("facebook-scraper not available – returning empty list.")
            return results
        for query in search_queries:
            try:
                for post in get_posts(page=query, options={"comments": True, "reactors": False}, limit=max_items):
                    results.append(
                        self._make_record(
                            platform="facebook",
                            source_id=post.get("post_id") or str(random.randint(1, 1_000_000)),
                            content=post.get("post_text", ""),
                            author=post.get("username", "facebook_user"),
                            author_profile_url=post.get("profile_url"),
                            source_url=post.get("post_url"),
                            likes=post.get("likes", 0),
                            posted_at=post.get("time") or datetime.utcnow(),
                        )
                    )
                    for cm in post.get("comments", []):
                        results.append(
                            self._make_record(
                                platform="facebook",
                                source_id=cm.get("comment_id") or str(random.randint(1, 1_000_000)),
                                content=cm.get("comment_text", ""),
                                author=cm.get("username", "facebook_user"),
                                author_profile_url=cm.get("profile_url"),
                                source_url=cm.get("comment_url"),
                                likes=cm.get("likes", 0),
                                posted_at=cm.get("time") or datetime.utcnow(),
                            )
                        )
            except Exception as e:
                logger.error(f"Facebook scraper failed for query {query}: {e}")
                continue
        return results

    # ---------------------------------------------------------------------
    # Twitter – using snscrape (no auth required)
    # ---------------------------------------------------------------------
    def fetch_twitter_tweets(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        results: List[dict] = []
        if not sntwitter:
            logger.warning("snscrape not available – returning empty list.")
            return results
        for query in search_queries:
            try:
                scraper = sntwitter.TwitterSearchScraper(query)
                for i, tweet in enumerate(scraper.get_items()):
                    if i >= max_items:
                        break
                    results.append(
                        self._make_record(
                            platform="twitter",
                            source_id=str(tweet.id),
                            content=tweet.content,
                            author=tweet.user.username,
                            author_profile_url=f"https://twitter.com/{tweet.user.username}",
                            source_url=tweet.url,
                            likes=getattr(tweet, "likeCount", 0) or 0,
                            posted_at=tweet.date,
                        )
                    )
            except Exception as e:
                logger.error(f"Twitter scraper failed for query {query}: {e}")
                continue
        return results

    # ---------------------------------------------------------------------
    # Instagram – using Instaloader
    # ---------------------------------------------------------------------
    def fetch_instagram_posts(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        results: List[dict] = []
        if not self.insta_loader:
            logger.warning("Instaloader not available – returning empty list.")
            return results
        for query in search_queries:
            try:
                if query.startswith("#"):
                    hashtag = query.lstrip("#")
                    for post in self.insta_loader.get_hashtag_posts(hashtag, max_count=max_items):
                        results.append(
                            self._make_record(
                                platform="instagram",
                                source_id=post.mediaid,
                                content=post.caption,
                                author=post.owner_username,
                                author_profile_url=f"https://www.instagram.com/{post.owner_username}/",
                                source_url=post.url,
                                likes=post.likes,
                                posted_at=post.date,
                            )
                        )
                else:
                    profile = instaloader.Profile.from_username(self.insta_loader.context, query)
                    for post in profile.get_posts():
                        if len(results) >= max_items:
                            break
                        results.append(
                            self._make_record(
                                platform="instagram",
                                source_id=post.mediaid,
                                content=post.caption,
                                author=profile.username,
                                author_profile_url=f"https://www.instagram.com/{profile.username}/",
                                source_url=post.url,
                                likes=post.likes,
                                posted_at=post.date,
                            )
                        )
            except Exception as e:
                logger.error(f"Instagram scraper failed for query {query}: {e}")
                continue
        return results

    # ---------------------------------------------------------------------
    # Google News – RSS feed
    # ---------------------------------------------------------------------
    def fetch_google_posts(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        results: List[dict] = []
        for kw in search_queries:
            try:
                rss_url = f"https://news.google.com/rss/search?q={kw.replace(' ', '+')}"
                feed = feedparser.parse(rss_url)
                for entry in feed.entries[:max_items]:
                    results.append(
                        self._make_record(
                            platform="google",
                            source_id=entry.get("id", entry.get("link")),
                            content=entry.get("title", "") + " " + entry.get("summary", ""),
                            author=entry.get("author", "google_news"),
                            source_url=entry.get("link"),
                            likes=0,
                            posted_at=datetime(*entry.published_parsed[:6]) if hasattr(entry, "published_parsed") else datetime.utcnow(),
                        )
                    )
            except Exception as e:
                logger.error(f"Google RSS fetch failed for keyword {kw}: {e}")
                continue
        return results

    # ---------------------------------------------------------------------
    # LinkedIn – placeholder (no public scraping without auth)
    # ---------------------------------------------------------------------
    def fetch_linkedin_posts(self, search_queries: List[str], max_items: int = 50) -> List[dict]:
        logger.info("LinkedIn scraping not implemented – returning empty list.")
        return []
