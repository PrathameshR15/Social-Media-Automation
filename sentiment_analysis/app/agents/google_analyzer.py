# app/agents/google_analyzer.py
"""Google Sentiment & Semantic Analyzer

Provides a thin wrapper around the Google Cloud Natural Language API. If the
`google-cloud-language` package is unavailable (e.g., during local demo or
testing), a lightweight mock implementation is used that returns neutral
sentiment and no entities.
"""

import logging
from typing import List, Dict

logger = logging.getLogger(__name__)

try:
    # The official client library
    from google.cloud import language_v1
    _google_client_available = True
except Exception as e:  # pragma: no cover
    logger.warning("google-cloud-language not installed or mis‑configured: %s", e)
    _google_client_available = False


class GoogleSentimentAnalyzer:
    """Analyze text using Google Cloud Natural Language API.

    The public method :meth:`analyze` returns a dictionary with keys:
    ``sentiment_score``, ``sentiment_magnitude``, ``entities`` (list of names)
    and ``summary`` (a short human‑readable sentence).
    """

    def __init__(self):
        if _google_client_available:
            self.client = language_v1.LanguageServiceClient()
        else:
            self.client = None

    def _analyze_sentiment(self, text: str):
        if not self.client:
            # Mock neutral sentiment
            class MockSentiment:
                def __init__(self, score, magnitude):
                    self.score = score
                    self.magnitude = magnitude
            return MockSentiment(score=0.0, magnitude=0.0)
        document = language_v1.Document(content=text, type_=language_v1.Document.Type.PLAIN_TEXT)
        sentiment = self.client.analyze_sentiment(request={"document": document}).document_sentiment
        return sentiment

    def _analyze_entities(self, text: str) -> List[str]:
        if not self.client:
            return []
        document = language_v1.Document(content=text, type_=language_v1.Document.Type.PLAIN_TEXT)
        response = self.client.analyze_entities(request={"document": document})
        # Return top 5 entity names by salience
        entities = sorted(response.entities, key=lambda e: e.salience, reverse=True)[:5]
        return [e.name for e in entities]

    def analyze(self, text: str) -> Dict[str, object]:
        """Run sentiment and entity extraction on *text*.

        Returns a dictionary with the following structure:
        ``{"sentiment_score": float, "sentiment_magnitude": float,
        "entities": List[str], "summary": str}``
        """
        if not text:
            return {
                "sentiment_score": 0.0,
                "sentiment_magnitude": 0.0,
                "entities": [],
                "summary": "Empty text.",
            }
        sentiment = self._analyze_sentiment(text)
        entities = self._analyze_entities(text)
        # Simple summary based on sentiment polarity
        if sentiment.score > 0.25:
            mood = "positive"
        elif sentiment.score < -0.25:
            mood = "negative"
        else:
            mood = "neutral"
        summary = f"The comment expresses a {mood} sentiment"
        if entities:
            summary += f" and mentions: {', '.join(entities[:3])}."
        else:
            summary += "."
        return {
            "sentiment_score": sentiment.score,
            "sentiment_magnitude": sentiment.magnitude,
            "entities": entities,
            "summary": summary,
        }
