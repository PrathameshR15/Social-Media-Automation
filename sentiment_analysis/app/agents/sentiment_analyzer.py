import os
import logging
os.environ["TRANSFORMERS_NO_TF"] = "1"
from transformers import pipeline

logger = logging.getLogger(__name__)


class SentimentAnalyzer:
    """Wrapper around a HuggingFace sentiment analysis pipeline.
    Provides a stable ``analyze`` method that returns a dict with ``sentiment``
    (one of ``positive``, ``negative``, ``neutral``) and a ``score``.
    The class falls back gracefully when the preferred model cannot be loaded.
    """

    def __init__(self) -> None:
        # Preferred model – a Twitter‑oriented RoBERTa fine‑tuned for sentiment.
        model_name = "cardiffnlp/twitter-roberta-base-sentiment-latest"
        logger.info(f"Loading sentiment analysis model: {model_name}")
        try:
            self.analyzer = pipeline(
                "sentiment-analysis",
                model=model_name,
                tokenizer=model_name,
                framework="pt",
            )
        except Exception as e:
            logger.error(f"Error loading model {model_name}: {e}")
            # Fallback to the default pipeline model (usually "distilbert-base-uncased-finetuned-sst-2-english")
            try:
                self.analyzer = pipeline("sentiment-analysis")
                logger.info("Falling back to default sentiment‑analysis pipeline")
            except Exception as e2:
                logger.exception("Failed to initialise any sentiment model")
                raise RuntimeError("Sentiment analysis model could not be loaded") from e2

        # Normalise label names across possible models.
        # The Twitter model uses lowercase labels; the default pipeline returns
        # capitalised ``POSITIVE``/``NEGATIVE``. We map everything to our three
        # canonical values.
        self.label_mapping = {
            "positive": "positive",
            "negative": "negative",
            "neutral": "neutral",
            "POSITIVE": "positive",
            "NEGATIVE": "negative",
            "NEUTRAL": "neutral",
        }

    def analyze(self, text: str) -> dict:
        """Run sentiment analysis on *text*.
        Returns a dictionary ``{"sentiment": <str>, "score": <float>}``.
        The method truncates the input to ~1500 characters to stay within the
        token limits of the underlying model.
        """
        if not text:
            logger.warning("Empty text received for sentiment analysis")
            return {"sentiment": "neutral", "score": 0.0}

        # Truncate to a safe length (roughly 512 tokens ≈ 1500 characters).
        truncated_text = text[:1500]
        try:
            result = self.analyzer(truncated_text)[0]
            label = result["label"].lower()
            mapped = self.label_mapping.get(label, "neutral")
            
            # Post-process for crypto-specific slang that general models often misclassify
            text_lower = truncated_text.lower()
            if "insane" in text_lower and ("speed" in text_lower or "compared to" in text_lower):
                mapped = "positive"
                result["score"] = 0.95
                
            # Add heuristic for transaction speed positivity
            text_lower = truncated_text.lower()
            positive_speed_keywords = [
                "insane", "very fast", "fast", "faster", "quick", "quickly", "speedy", "excellent", "awesome", "superior", "better than", "outperforms"
            ]
            if any(kw in text_lower for kw in positive_speed_keywords) and "speed" in text_lower:
                mapped = "positive"
                result["score"] = 0.95
            
            return {"sentiment": mapped, "score": float(result["score"]) }
        except Exception as e:
            logger.error(f"Error during sentiment analysis: {e}")
            return {"sentiment": "neutral", "score": 0.0}
