import pandas as pd
from sqlalchemy.orm import Session
from sentiment_analysis.app.database.models import SocialData
import logging

logger = logging.getLogger(__name__)

class InsightGenerator:
    def __init__(self, db_session: Session):
        self.db = db_session

    def generate_report(self) -> str:
        """
        Generates a simple text-based AI insight report by analyzing DB trends.
        """
        try:
            # Query the data
            query = self.db.query(SocialData.sentiment, SocialData.platform)
            df = pd.read_sql(query.statement, self.db.bind)
            
            if df.empty:
                return "Not enough data to generate insights yet."
                
            total_posts = len(df)
            sentiment_counts = df['sentiment'].value_counts()
            
            pos = sentiment_counts.get("positive", 0)
            neg = sentiment_counts.get("negative", 0)
            neu = sentiment_counts.get("neutral", 0)
            
            pos_pct = (pos / total_posts) * 100
            neg_pct = (neg / total_posts) * 100
            
            insight = f"Analysis based on {total_posts} social media interactions. "
            
            if pos_pct > 60:
                insight += "The overall sentiment towards MST Blockchain is highly positive, indicating strong community support and optimism. "
            elif neg_pct > 40:
                insight += "There is significant negative sentiment present, suggesting potential concerns or FUD in the community that needs addressing. "
            else:
                insight += "The community sentiment is largely neutral or mixed. "
                
            insight += f"Currently, {pos_pct:.1f}% of discussions are positive, while {neg_pct:.1f}% are negative."
            
            return insight
            
        except Exception as e:
            logger.error(f"Failed to generate insight: {e}")
            return "Unable to generate insights at this time due to an error."
