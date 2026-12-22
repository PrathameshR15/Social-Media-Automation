import re
import html
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

# Try to download stopwords if not present (this runs once)
try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords', quiet=True)
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt', quiet=True)

class TextCleaner:
    def __init__(self):
        self.stop_words = set(stopwords.words('english'))

    def clean_text(self, text: str) -> str:
        if not text:
            return ""
        
        # Decode HTML entities
        text = html.unescape(text)
        
        # Remove URLs
        text = re.sub(r'http\S+|www\.\S+', '', text)
        
        # Remove mentions
        text = re.sub(r'@\w+', '', text)
        
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text).strip()
        
        return text

    def extract_hashtags(self, text: str) -> list[str]:
        if not text:
            return []
        hashtags = re.findall(r'#\w+', text)
        return [tag.lower() for tag in hashtags]

    def extract_topics(self, text: str, max_topics: int = 3) -> list[str]:
        if not text:
            return []
        # Basic extraction: clean text, tokenize, remove stopwords and short words
        cleaned = re.sub(r'[^a-zA-Z\s]', '', text).lower()
        words = word_tokenize(cleaned)
        
        topics = [w for w in words if w not in self.stop_words and len(w) > 3]
        
        # Get frequency
        freq = nltk.FreqDist(topics)
        return [word for word, count in freq.most_common(max_topics)]
