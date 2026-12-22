"""Shared data-querying, filtering, and aggregation logic for the HTML/CSS dashboard."""

from datetime import datetime
import itertools
import re
from typing import Any
import pandas as pd
from sqlalchemy.orm import Session

from sentiment_analysis.app.database.models import SocialData

OFFICIAL_PROFILES = [
    "facebook.com/mstblockchain",
    "youtube.com/@mst_blockchain",
    "youtube.com/@mstblockchain",
    "youtube.com/mstblockchain",
    "instagram.com/mstblockchain",
    "instagram.com/mstofficial",
    "linkedin.com/company/mstblockchain",
    "linkedin.com/company/masterstroke-technosoft",
    "twitter.com/mstblockchain",
    "x.com/mstblockchain",
]

OFFICIAL_EXACT_HANDLES = {
    "mst",
    "mstblockchain",
    "mst_blockchain",
    "mst-blockchain",
    "mst blockchain",
    "mstofficial",
    "mst_official",
    "mst-official",
    "mst official",
    "mstadmin",
    "mst_admin",
    "masterstroke",
    "masterstroke technosoft",
    "masterstroketechnosoft",
    "technosoft",
}

_NORMALIZED_OFFICIAL_HANDLES = {re.sub(r"[\s_\-@]", "", h) for h in OFFICIAL_EXACT_HANDLES}
_SOCIAL_PLATFORMS = ["facebook", "instagram", "linkedin", "twitter", "x", "youtube"]
_SOCIAL_DOMAINS = [
    "facebook.com", "youtube.com", "instagram.com",
    "linkedin.com", "twitter.com", "x.com", "tiktok.com", "reddit.com",
]
_MONTH_ORDER = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def is_official_account_data(row: Any) -> bool:
    """Detect if a post was authored by official MST Blockchain brand accounts or profiles."""
    if isinstance(row, dict):
        author = str(row.get("author") or "").lower().strip()
        author_profile = str(row.get("author_profile_url") or "").lower().strip()
    else:
        author = str(getattr(row, "author", "") or (row.get("author") if hasattr(row, "get") else "") or "").lower().strip()
        author_profile = str(
            getattr(row, "author_profile_url", "") or (row.get("author_profile_url") if hasattr(row, "get") else "") or ""
        ).lower().strip()

    norm_auth = re.sub(r"[\s_\-@]", "", author)
    if norm_auth in _NORMALIZED_OFFICIAL_HANDLES:
        return True
    if "mstblockchain" in norm_auth or "masterstroke" in norm_auth:
        return True
    if any(op in author_profile for op in OFFICIAL_PROFILES):
        return True
    return False


def _resolve_profile_link(row: pd.Series) -> str:
    """Resolve the best clickable profile or post URL for a record."""
    platform = str(row.get("platform") or "").lower()
    author_url = row.get("author_profile_url")
    if author_url:
        if platform == "facebook" and "facebook.com" in author_url:
            return author_url
        if platform == "instagram" and "instagram.com" in author_url:
            return author_url
        if platform in ("twitter", "x") and ("twitter.com" in author_url or "x.com" in author_url):
            return author_url
        if platform == "linkedin" and "linkedin.com" in author_url:
            return author_url
        if platform == "youtube" and ("youtube.com" in author_url or "youtu.be" in author_url):
            return author_url
    source_url = row.get("source_url")
    return source_url if source_url else "Profile link unavailable"


def load_social_dataframe(db: Session) -> pd.DataFrame:
    """Load social_data rows into a normalized DataFrame matching dashboard expectations."""
    rows = db.query(SocialData).all()
    default_columns = [
        "id", "platform", "sentiment", "created_at", "comment", "author",
        "author_profile_url", "source_url", "profile_link", "engagement", "topics", "hashtags", "is_official",
    ]
    if not rows:
        return pd.DataFrame(columns=default_columns)

    records = [
        {
            "id": r.id,
            "platform": (r.platform or "unknown").strip().lower(),
            "sentiment": (r.sentiment or "neutral").strip().lower(),
            "created_at": r.posted_at or r.created_at or datetime.utcnow(),
            "comment": r.content or "",
            "author": r.author or f"{r.platform}_user{r.id}",
            "author_profile_url": r.author_profile_url,
            "source_url": getattr(r, "source_url", None),
            "profile_link": r.author_profile_url,
            "engagement": (getattr(r, "likes", 0) or 0) + (getattr(r, "comments", 0) or 0) + (getattr(r, "shares", 0) or 0),
            "topics": getattr(r, "topics", "") or "",
            "hashtags": getattr(r, "hashtags", "") or "",
            "is_official": is_official_account_data({
                "author": r.author,
                "author_profile_url": r.author_profile_url,
            }),
        }
        for r in rows
    ]
    df = pd.DataFrame.from_records(records)
    if not df.empty:
        df["created_at"] = pd.to_datetime(df["created_at"])
    return df


def build_dashboard_payload(
    db: Session,
    scope: str = "My Social Media Include",
    keywords: str = "MST, MST Blockchain, MST Token",
    platforms: list[str] | None = None,
) -> dict[str, Any]:
    """Build the full JSON payload required by the HTML/CSS/JS sentiment dashboard."""
    df_full = load_social_dataframe(db)
    exclusion_debug: list[dict[str, Any]] = []
    excluded_count = 0

    if scope == "My Social Media Include":
        df_scope = df_full[df_full["platform"].str.lower().isin(_SOCIAL_PLATFORMS)].copy().reset_index(drop=True)
        scope_message = f"All Social Media loaded: {df_scope.shape[0]} posts across Facebook, Instagram, LinkedIn, YouTube & Twitter"
    elif scope == "My Social Media Exclude":
        df_scope = df_full[df_full["platform"].str.lower().isin(_SOCIAL_PLATFORMS)].copy().reset_index(drop=True)
        is_official = df_scope.apply(is_official_account_data, axis=1) if not df_scope.empty else pd.Series(dtype=bool)
        df_before = df_scope.copy()
        if not df_scope.empty:
            df_scope = df_scope[~is_official].drop_duplicates().reset_index(drop=True)
            excluded_count = int(is_official.sum())
            before_counts = df_before["platform"].value_counts().rename("before")
            after_counts = df_scope["platform"].value_counts().rename("after")
            debug_df = pd.concat([before_counts, after_counts], axis=1).fillna(0).astype(int)
            debug_df["official_excluded"] = debug_df["before"] - debug_df["after"]
            for plat, r in debug_df.iterrows():
                exclusion_debug.append({
                    "platform": str(plat),
                    "before": int(r["before"]),
                    "after": int(r["after"]),
                    "official_excluded": int(r["official_excluded"]),
                })
        scope_message = (
            f"Exclude filter applied: {df_scope.shape[0]} community posts across Facebook, Instagram, "
            f"LinkedIn, Twitter & YouTube ({excluded_count} official brand posts excluded)"
        )
    elif scope == "Google Data":
        df_scope = df_full[df_full["platform"].str.lower() == "google"].copy()
        if not df_scope.empty and "source_url" in df_scope.columns:
            def _exclude_social(url: str) -> bool:
                if not url:
                    return True
                lowered = str(url).lower()
                return not any(dom in lowered for dom in _SOCIAL_DOMAINS)

            df_scope = df_scope[df_scope["source_url"].apply(_exclude_social)]
            df_scope["profile_link"] = df_scope["source_url"].apply(lambda x: x if x else "Source link unavailable")
        scope_message = "Google Data filter applied."
    else:
        df_scope = df_full.copy()
        scope_message = "All data loaded."

    if not df_scope.empty and scope != "Google Data":
        df_scope["profile_link"] = df_scope.apply(_resolve_profile_link, axis=1)

    if keywords and keywords.strip() and not df_scope.empty:
        kw_list = [kw.strip() for kw in keywords.split(",") if kw.strip()]
        default_kws = {"mst", "mst blockchain", "mst token"}
        is_default_kw = {k.lower() for k in kw_list} == default_kws
        if kw_list and not is_default_kw:
            pattern = "|".join(map(re.escape, kw_list))
            text_cols = [c for c in ["comment", "content", "topics", "hashtags", "author"] if c in df_scope.columns]
            if text_cols:
                combined_match = pd.Series(False, index=df_scope.index)
                for col in text_cols:
                    combined_match = combined_match | df_scope[col].astype(str).str.contains(pattern, case=False, regex=True)
                df_scope = df_scope[combined_match].reset_index(drop=True)

    df = df_scope.copy()
    if not df.empty and "created_at" in df.columns:
        df = df.sort_values(by="created_at", ascending=False).reset_index(drop=True)

    total_count = int(len(df))
    if not df.empty and "sentiment" in df.columns:
        sentiment_dist = df["sentiment"].value_counts(normalize=True) * 100
        pos_pct = float(sentiment_dist.get("positive", 0.0))
        neg_pct = float(sentiment_dist.get("negative", 0.0))
        neu_pct = float(sentiment_dist.get("neutral", 0.0))
    else:
        pos_pct = neg_pct = neu_pct = 0.0

    # All-time channel counts from full DB
    platform_counts_all = df_full["platform"].str.lower().value_counts().to_dict() if not df_full.empty else {}
    active_sources_count = sum(
        1 for k in ["youtube", "facebook", "instagram", "linkedin", "twitter", "google"]
        if platform_counts_all.get(k, 0) > 0
    )

    latest_ts = (
        df["created_at"].max().strftime("%Y-%m-%d %H:%M")
        if (not df.empty and "created_at" in df.columns)
        else datetime.utcnow().strftime("%Y-%m-%d %H:%M")
    )

    # Sentiment Distribution (pie)
    all_sentiments_pie = ["positive", "negative", "neutral"]
    if not df.empty:
        counts_series = df[df["sentiment"].isin(all_sentiments_pie)]["sentiment"].value_counts().reindex(
            all_sentiments_pie, fill_value=0
        )
        pie_counts = {s: int(counts_series.get(s, 0)) for s in all_sentiments_pie}
    else:
        pie_counts = {s: 0 for s in all_sentiments_pie}

    # Sentiment by Platform (grouped bar)
    bar_platforms = (
        ["facebook", "instagram", "linkedin", "twitter", "youtube"]
        if scope != "Google Data"
        else (sorted(df["platform"].dropna().unique().tolist()) if not df.empty else ["google"])
    )
    bar_sentiments = ["negative", "neutral", "positive"]
    if not df.empty:
        df_bar = df.copy()
        df_bar["platform_lower"] = df_bar["platform"].str.lower()
        grouped = df_bar.groupby(["platform_lower", "sentiment"]).size().to_dict()
        bar_series = {
            s: [int(grouped.get((p, s), 0)) for p in bar_platforms]
            for s in bar_sentiments
        }
    else:
        bar_series = {s: [0 for _ in bar_platforms] for s in bar_sentiments}

    # Monthly Trend (12-month line)
    if not df.empty:
        df_m = df.copy()
        df_m["month_name"] = df_m["created_at"].dt.strftime("%b")
        real_counts = df_m.groupby(["month_name", "sentiment"]).size().to_dict()
        active_sentiments = [s for s in ["negative", "positive", "neutral", "mixed"] if s in df_m["sentiment"].unique()]
        if not active_sentiments:
            active_sentiments = ["negative", "positive", "neutral"]
        monthly_series = {
            s: [int(real_counts.get((m, s), 0)) for m in _MONTH_ORDER]
            for s in active_sentiments
        }
    else:
        monthly_series = {}

    # Top Hashtags (top 10)
    top_hashtags: list[dict[str, Any]] = []
    if not df.empty and "hashtags" in df.columns:
        tags_series = df["hashtags"].dropna().astype(str).str.split(",")
        all_tags = [t.strip() for sublist in tags_series for t in sublist if t.strip()]
        if all_tags:
            tag_counts = pd.Series(all_tags).value_counts().head(10)
            top_hashtags = [{"hashtag": str(k), "count": int(v)} for k, v in tag_counts.items()]

    # Recent Posts & Comments table (filtered by selected platforms if supplied)
    platform_options = (
        ["facebook", "instagram", "linkedin", "twitter", "youtube"]
        if scope != "Google Data"
        else ["google"]
    )
    active_in_scope = (
        [p for p in sorted(df["platform"].unique().tolist()) if p in platform_options]
        if not df.empty
        else []
    )
    selected = [p for p in (platforms or []) if p in platform_options]
    filtered_df = df[df["platform"].isin(selected)] if (not df.empty and selected) else df

    posts: list[dict[str, Any]] = []
    if not filtered_df.empty:
        for _, row in filtered_df.iterrows():
            dt_val = row["created_at"]
            dt_str = pd.to_datetime(dt_val).strftime("%Y-%m-%d %H:%M") if pd.notnull(dt_val) else ""
            posts.append({
                "created_at": dt_str,
                "author": str(row.get("author") or ""),
                "profile_link": str(row.get("profile_link") or ""),
                "platform": str(row.get("platform") or ""),
                "sentiment": str(row.get("sentiment") or "neutral"),
                "comment": str(row.get("comment") or ""),
            })

    return {
        "scope": scope,
        "scope_message": scope_message,
        "excluded_count": excluded_count,
        "exclusion_debug": exclusion_debug,
        "latest_timestamp": latest_ts,
        "active_sources_count": active_sources_count,
        "metrics": {
            "total_count": total_count,
            "scope_total": int(len(df_scope)),
            "positive_pct": round(pos_pct, 1),
            "negative_pct": round(neg_pct, 1),
            "neutral_pct": round(neu_pct, 1),
        },
        "channels": [
            {"name": "Facebook Posts", "key": "facebook", "color": "#1877F2", "icon": "f", "count": int(platform_counts_all.get("facebook", 0)), "badge": "amber"},
            {"name": "Instagram Hashtags", "key": "instagram", "color": "#E4405F", "icon": "IG", "count": int(platform_counts_all.get("instagram", 0)), "badge": "amber"},
            {"name": "LinkedIn Search", "key": "linkedin", "color": "#0A66C2", "icon": "in", "count": int(platform_counts_all.get("linkedin", 0)), "badge": "blue"},
            {"name": "Twitter / X Search", "key": "twitter", "color": "#111827", "icon": "𝕏", "count": int(platform_counts_all.get("twitter", 0) + platform_counts_all.get("x", 0)), "badge": "blue"},
            {"name": "YouTube & Google", "key": "youtube", "color": "#FF0000", "icon": "▶", "count": int(platform_counts_all.get("youtube", 0) + platform_counts_all.get("google", 0)), "badge": "sage"},
        ],
        "charts": {
            "pie": pie_counts,
            "platform_bar": {
                "platforms": bar_platforms,
                "series": bar_series,
            },
            "monthly_trend": {
                "months": _MONTH_ORDER,
                "series": monthly_series,
            },
        },
        "top_hashtags": top_hashtags,
        "table": {
            "title": "Recent Google Search Data & Articles" if scope == "Google Data" else "Recent Posts & Comments",
            "platform_options": platform_options,
            "active_in_scope": active_in_scope,
            "posts": posts,
        },
    }
