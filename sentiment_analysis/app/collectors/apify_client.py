import logging
import re
from datetime import datetime
from apify_client import ApifyClient
from sentiment_analysis.app.config import settings

logger = logging.getLogger(__name__)


def _parse_timestamp(value) -> str:
    """Normalize epoch seconds/milliseconds or string timestamps to ISO-8601."""
    if value is None or value == "":
        return datetime.utcnow().isoformat()
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.utcfromtimestamp(ts).isoformat()
        except Exception:
            return datetime.utcnow().isoformat()
    return str(value)


def _select_search_terms(search_queries: list[str], default: list[str]) -> list[str]:
    """Drop overly broad <=3-char terms (like 'MST') when specific phrases exist."""
    queries = [q.strip() for q in (search_queries or []) if q and q.strip()]
    if not queries:
        return list(default)
    specific = [q for q in queries if len(q) > 3]
    return specific if specific else queries


class SocialDataCollector:
    """Real data collector connecting to low-cost Apify actors without mock fallbacks.
    Only authentic real data is extracted and returned.
    """

    def __init__(self):
        self.token = settings.APIFY_TOKEN or settings.APIFY_API_TOKEN
        self.client = ApifyClient(self.token) if self.token else None

    def _run_actor_items(self, actor_id: str, run_input: dict, label: str) -> list[dict]:
        """Execute an Apify actor and return raw dataset items, or [] on error/missing token."""
        if not self.client:
            logger.warning("Apify client not initialized (missing token).")
            return []
        try:
            logger.info(f"Starting Apify {label} scrape ({actor_id})")
            run = self.client.actor(actor_id).call(run_input=run_input)
            dataset_id = (
                run.get("defaultDatasetId")
                if isinstance(run, dict)
                else getattr(run, "default_dataset_id", None) or getattr(run, "defaultDatasetId", None)
            )
            if not dataset_id:
                logger.warning(f"Apify {label} run returned no dataset ID: {type(run)}")
                return []
            return list(self.client.dataset(dataset_id).iterate_items())
        except Exception as e:
            logger.error(f"Apify {label} scrape failed: {e}")
            return []

    def fetch_youtube_comments(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real YouTube videos via Apify."""
        search_kw = " ".join(search_queries) if search_queries else "MST Blockchain"
        run_input = {
            "searchKeywords": search_kw,
            "maxResults": max_items,
        }
        items = []
        for item in self._run_actor_items("streamers/youtube-scraper", run_input, "YouTube"):
            if not item.get("title") and not item.get("text"):
                continue
            content = item.get("title", "")
            if item.get("text"):
                content += f" - {item.get('text')[:300]}"
            items.append({
                "platform": "youtube",
                "source_id": str(item.get("id") or item.get("url") or ""),
                "content": content,
                "author": item.get("channelName") or item.get("channelUsername") or "unknown",
                "author_profile_url": item.get("channelUrl") or None,
                "source_url": item.get("url") or (f"https://www.youtube.com/watch?v={item.get('id')}" if item.get("id") else ""),
                "likes": int(item.get("likes") or 0),
                "posted_at": _parse_timestamp(item.get("date")),
            })
        logger.info(f"Retrieved {len(items)} real YouTube items.")
        return items

    def fetch_facebook_comments(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real Facebook posts via low-cost keyword search actor."""
        terms = _select_search_terms(search_queries, ["MST Blockchain", "MST Token"])
        items = []
        seen_ids = set()

        for term in terms:
            run_input = {
                "query": term,
                "resultsCount": max_items,
                "maxItems": max_items,
            }
            for item in self._run_actor_items("scraper_one/facebook-posts-search", run_input, f"Facebook ({term})"):
                content = item.get("postText") or item.get("text") or item.get("message") or item.get("title") or ""
                source_id = str(item.get("postId") or item.get("id") or item.get("url") or "")
                if not content or not source_id or source_id in seen_ids:
                    continue
                seen_ids.add(source_id)

                author_raw = item.get("author")
                if isinstance(author_raw, dict):
                    author_name = author_raw.get("name") or "Facebook User"
                    author_url = author_raw.get("profileUrl") or (
                        f"https://www.facebook.com/{author_raw['id']}" if author_raw.get("id") else None
                    )
                else:
                    author_name = str(author_raw) if author_raw else (item.get("profileName") or "Facebook User")
                    author_url = item.get("profileUrl") or item.get("authorProfileUrl") or None

                items.append({
                    "platform": "facebook",
                    "source_id": source_id,
                    "content": content,
                    "author": author_name,
                    "author_profile_url": author_url,
                    "source_url": item.get("url") or item.get("facebookUrl") or "",
                    "likes": int(item.get("reactionsCount") or item.get("likesCount") or item.get("likes") or 0),
                    "posted_at": _parse_timestamp(item.get("timestamp") or item.get("date")),
                })
                if len(items) >= max_items:
                    break
            if len(items) >= max_items or items:
                break

        logger.info(f"Retrieved {len(items)} real Facebook items.")
        return items

    def fetch_twitter_tweets(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real Twitter/X tweets via ultra-low-cost pay-per-result search actor."""
        terms = _select_search_terms(search_queries, ["MST Blockchain", "MST Token"])
        run_input = {
            "searchTerms": terms,
            "maxItems": max_items,
            "queryType": "Latest",
        }
        items = []
        for item in self._run_actor_items(
            "kaitoeasyapi/twitter-x-data-tweet-scraper-pay-per-result-cheapest",
            run_input,
            "Twitter",
        ):
            if item.get("noResults"):
                continue
            content = item.get("text") or item.get("full_text") or ""
            source_id = str(item.get("id") or item.get("tweetId") or "")
            if not content or not source_id:
                continue

            author_raw = item.get("author")
            if isinstance(author_raw, dict):
                author_handle = author_raw.get("userName") or author_raw.get("name") or "unknown"
                author_url = author_raw.get("url") or (f"https://x.com/{author_handle}" if author_handle != "unknown" else None)
            else:
                author_handle = item.get("userName") or (str(author_raw) if author_raw else "unknown")
                author_url = f"https://x.com/{author_handle}" if author_handle != "unknown" else None

            items.append({
                "platform": "twitter",
                "source_id": source_id,
                "content": content,
                "author": author_handle,
                "author_profile_url": author_url,
                "source_url": item.get("url") or item.get("twitterUrl") or f"https://x.com/{author_handle}/status/{source_id}",
                "likes": int(item.get("likeCount") or item.get("likes") or 0),
                "posted_at": _parse_timestamp(item.get("createdAt") or item.get("timestamp")),
            })
        logger.info(f"Retrieved {len(items)} real Twitter items.")
        return items

    def fetch_instagram_posts(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real Instagram posts via low-cost hashtag scraper."""
        terms = _select_search_terms(search_queries, ["mstblockchain", "msttoken"])
        hashtags = []
        for term in terms:
            tag = re.sub(r"[^a-zA-Z0-9_]", "", term.lstrip("#")).lower()
            if tag and tag not in hashtags:
                hashtags.append(tag)
        if not hashtags:
            hashtags = ["mstblockchain", "msttoken"]

        per_tag = max(1, max_items // len(hashtags))
        run_input = {
            "hashtags": hashtags,
            "resultsType": "posts",
            "resultsLimit": per_tag,
        }
        items = []
        seen_ids = set()
        for item in self._run_actor_items("apify/instagram-hashtag-scraper", run_input, "Instagram"):
            if item.get("error"):
                continue
            content = item.get("caption") or item.get("title") or ""
            source_id = str(item.get("id") or item.get("shortCode") or "")
            if not content or not source_id or source_id in seen_ids:
                continue
            seen_ids.add(source_id)

            owner = item.get("ownerUsername") or "instagram_user"
            items.append({
                "platform": "instagram",
                "source_id": source_id,
                "content": content,
                "author": owner,
                "author_profile_url": f"https://www.instagram.com/{owner}/",
                "source_url": item.get("url") or f"https://www.instagram.com/p/{item.get('shortCode', '')}/",
                "likes": int(item.get("likesCount") or 0),
                "posted_at": _parse_timestamp(item.get("timestamp")),
            })
            if len(items) >= max_items or items:
                break
        logger.info(f"Retrieved {len(items)} real Instagram items.")
        return items

    def fetch_linkedin_posts(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real LinkedIn posts via low-cost no-cookie post search actor."""
        terms = _select_search_terms(search_queries, ["MST Blockchain", "MST Token"])
        per_query = max(1, max_items // len(terms))
        run_input = {
            "searchQueries": terms,
            "maxPosts": per_query,
            "scrapeComments": False,
            "scrapeReactions": False,
        }
        items = []
        seen_ids = set()
        for item in self._run_actor_items("harvestapi/linkedin-post-search", run_input, "LinkedIn"):
            if item.get("type") == "error":
                continue
            content = item.get("content") or item.get("text") or item.get("title") or ""
            source_id = str(item.get("id") or item.get("entityId") or item.get("linkedinUrl") or "")
            if not content or not source_id or source_id in seen_ids:
                continue
            seen_ids.add(source_id)

            author_raw = item.get("author")
            if isinstance(author_raw, dict):
                author_name = author_raw.get("name") or "LinkedIn User"
                author_url = author_raw.get("linkedinUrl") or None
            else:
                author_name = str(author_raw) if author_raw else "LinkedIn User"
                author_url = item.get("authorProfileUrl") or None

            engagement = item.get("engagement") if isinstance(item.get("engagement"), dict) else {}
            posted_obj = item.get("postedAt") if isinstance(item.get("postedAt"), dict) else {}
            posted_raw = posted_obj.get("date") or posted_obj.get("timestamp") or item.get("timestamp")

            items.append({
                "platform": "linkedin",
                "source_id": source_id,
                "content": content,
                "author": author_name,
                "author_profile_url": author_url,
                "source_url": item.get("linkedinUrl") or item.get("shareLinkedinUrl") or item.get("url") or "",
                "likes": int(engagement.get("likes") or item.get("likes") or 0),
                "posted_at": _parse_timestamp(posted_raw),
            })
            if len(items) >= max_items or items:
                break
        logger.info(f"Retrieved {len(items)} real LinkedIn items.")
        return items

    def fetch_google_posts(self, search_queries: list[str], max_items: int = 50) -> list[dict]:
        """Fetch real Google search results via Apify."""
        search_kw = " ".join(search_queries) if search_queries else "MST Blockchain"
        run_input = {
            "queries": search_kw,
            "maxPagesPerQuery": 1,
        }
        items = []
        for dataset_item in self._run_actor_items("apify/google-search-scraper", run_input, "Google Search"):
            organic = dataset_item.get("organicResults", [])
            for res in organic[:max_items]:
                url = res.get("url")
                title = res.get("title", "")
                desc = res.get("description", "")
                content = f"{title} - {desc}".strip(" -")
                if not content or not url:
                    continue
                items.append({
                    "platform": "google",
                    "source_id": str(url),
                    "content": content,
                    "author": res.get("displayedUrl") or "Google Result",
                    "author_profile_url": None,
                    "source_url": url,
                    "likes": 0,
                    "posted_at": datetime.utcnow().isoformat(),
                })
        logger.info(f"Retrieved {len(items)} real Google items.")
        return items
