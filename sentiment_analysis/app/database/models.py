from sqlalchemy import Column, Integer, String, Text, DateTime, Float, ForeignKey
from sqlalchemy.orm import declarative_base
from datetime import datetime

Base = declarative_base()

class SocialData(Base):
    __tablename__ = "social_data"

    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String(50), index=True) # e.g., 'youtube', 'facebook'
    source_id = Column(String(255), unique=True, index=True) # The ID from the platform to avoid dupes
    content = Column(Text, nullable=False)
    cleaned_content = Column(Text, nullable=True)
    author = Column(String(255), nullable=True)
    author_profile_url = Column(String(512), nullable=True)  # Exact profile URL of the commenter
    source_url = Column(String(512), nullable=True)  # URL of the source post/video
    posted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # NLP extracted fields
    sentiment = Column(String(20), index=True, nullable=True) # positive, negative, neutral
    sentiment_score = Column(Float, nullable=True)
    topics = Column(String(255), nullable=True) # comma separated
    hashtags = Column(String(255), nullable=True) # comma separated
    
    # Engagement
    likes = Column(Integer, default=0)
    comments = Column(Integer, default=0)
    shares = Column(Integer, default=0)

class SemanticData(Base):
    __tablename__ = "semantic_data"

    id = Column(Integer, primary_key=True, index=True)
    social_data_id = Column(Integer, ForeignKey("social_data.id"))
    
    topic = Column(String(255), nullable=True)
    keywords = Column(Text, nullable=True)
    entities = Column(Text, nullable=True)
    intent = Column(String(255), nullable=True)
    aspect = Column(String(255), nullable=True)
    context_meaning = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
