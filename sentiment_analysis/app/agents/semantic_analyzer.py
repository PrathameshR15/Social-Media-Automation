import logging
import re
import nltk
from nltk.tokenize import word_tokenize
from nltk.corpus import stopwords

logger = logging.getLogger(__name__)

# Ensure NLTK data is available
try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords', quiet=True)
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt', quiet=True)

class SemanticAnalyzer:
    """
    Performs semantic analysis on text to extract topic, keywords, entities, intent, aspect, and context.
    This implementation uses lightweight NLP heuristics to avoid requiring heavy LLM API calls,
    following the same architectural pattern as the SentimentAnalyzer.
    """
    
    def __init__(self):
        self.stop_words = set(stopwords.words('english'))
        
        # Simple intent heuristics
        self.intent_keywords = {
            "inquiry": ["how", "what", "why", "where", "when", "explain", "help", "support"],
            "complaint": ["issue", "problem", "broken", "worst", "bad", "fail", "terrible", "scam"],
            "praise": ["great", "awesome", "good", "amazing", "love", "best", "thanks", "thank"],
            "transaction": ["buy", "sell", "trade", "swap", "stake", "unstake", "transfer"]
        }
        
        # Simple aspect heuristics (for crypto/blockchain)
        self.aspect_keywords = {
            "price": ["price", "moon", "dump", "pump", "value", "worth", "chart", "dip"],
            "tech": ["speed", "fast", "slow", "network", "node", "gas", "fee", "smart contract"],
            "community": ["community", "devs", "team", "founder", "discord", "telegram"]
        }

    def analyze(self, text: str) -> dict:
        """
        Run semantic analysis on the provided text.
        Returns a dictionary containing extracted semantic fields.
        """
        if not text:
            return {
                "topic": "Unknown",
                "keywords": "",
                "entities": "",
                "intent": "Unknown",
                "aspect": "Unknown",
                "context_meaning": "No text provided.",
                "summary": "Empty text."
            }
            
        cleaned_text = text.lower()
        words = [w for w in word_tokenize(re.sub(r'[^a-zA-Z\s]', '', cleaned_text)) if w not in self.stop_words and len(w) > 2]
        
        # Extract Keywords
        freq = nltk.FreqDist(words)
        top_keywords = [word for word, count in freq.most_common(5)]
        
        # Extract Topic
        topic = top_keywords[0].capitalize() if top_keywords else "General"
        
        # Extract Intent
        detected_intent = "discussion"
        for intent, kw_list in self.intent_keywords.items():
            if any(kw in cleaned_text for kw in kw_list):
                detected_intent = intent
                break
                
        # Extract Aspect
        detected_aspect = "general"
        for aspect, kw_list in self.aspect_keywords.items():
            if any(kw in cleaned_text for kw in kw_list):
                detected_aspect = aspect
                break
                
        # Mock Entities (Capitalized words in original text)
        original_words = word_tokenize(re.sub(r'[^\w\s]', '', text))
        entities = list(set([w for w in original_words if w.istitle() and w.lower() not in self.stop_words]))
        entities_str = ", ".join(entities[:3]) if entities else "None"
        
        # Generate Context and Summary
        context = f"User is discussing {topic} in the context of {detected_aspect}."
        summary = f"A {detected_intent} regarding {detected_aspect} related to {topic}."
        
        return {
            "topic": topic,
            "keywords": ", ".join(top_keywords),
            "entities": entities_str,
            "intent": detected_intent.capitalize(),
            "aspect": detected_aspect.capitalize(),
            "context_meaning": context,
            "summary": summary
        }
