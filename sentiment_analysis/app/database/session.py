# d:/Users/Admin/Documents/MST Blockchain/Sentiment Analysis/app/database/session.py
"""Database session handling with lazy engine creation and automatic corruption recovery.

Exports a callable ``SessionLocal()`` that returns a SQLAlchemy ``Session`` instance.
It lazily creates the engine on first use, verifies the SQLite file, backs up a
corrupted DB and creates a fresh one if needed, and attempts to enable WAL mode.
"""

import logging
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import NullPool

from sentiment_analysis.app.config import settings

# ----------------------------------------------------------------------
# Global placeholders – populated lazily
# ----------------------------------------------------------------------
_engine = None  # type: ignore
_SessionFactory = None  # type: ignore


def _db_path() -> Path:
    """Return the filesystem path of the SQLite database from ``settings.DATABASE_URL``.

    Expected formats:
        - ``sqlite:///./social_sentiment.db``
        - ``sqlite:///social_sentiment.db``
    """
    return Path(settings.DATABASE_URL.split('///')[-1])


def _backup_corrupted_db(db_path: Path) -> None:
    """Rename a corrupted DB file to ``*.bak`` (if it exists)."""
    if db_path.exists():
        backup = db_path.with_suffix('.bak')
        try:
            db_path.rename(backup)
            logging.info("Corrupted DB backed up to %s", backup)
        except Exception as exc:
            logging.warning("Failed to backup corrupted DB: %s", exc)


def _create_engine() -> None:
    """Create the SQLAlchemy engine and session factory.

    Steps:
    1️⃣ Run ``SELECT 1`` to test DB health.
    2️⃣ If it fails, back up the corrupted file and let SQLite create a fresh DB.
    3️⃣ Attempt to enable WAL mode (fallback to DELETE on error).
    4️⃣ Populate ``_engine`` and ``_SessionFactory``.
    """
    global _engine, _SessionFactory

    db_path = _db_path()

    # --------------------------------------------------------------
    # 1️⃣ Verify integrity (or recreate a fresh DB)
    # --------------------------------------------------------------
    try:
        test_engine = create_engine(
            settings.DATABASE_URL,
            connect_args={"check_same_thread": False, "timeout": 30},
            poolclass=NullPool,
            future=True,
        )
        with test_engine.begin() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError as err:
        logging.error("SQLite database appears corrupted: %s", err)
        _backup_corrupted_db(db_path)
        # Creating a new engine automatically generates a fresh empty DB file.
        _engine = create_engine(
            settings.DATABASE_URL,
            connect_args={"check_same_thread": False, "timeout": 30},
            poolclass=NullPool,
            future=True,
        )
        # Ensure all tables are created for fresh DB
        from sentiment_analysis.app.database.models import Base
        Base.metadata.create_all(bind=_engine)
        logging.info("Created fresh SQLite database at %s", db_path)
    else:
        _engine = create_engine(
            settings.DATABASE_URL,
            connect_args={"check_same_thread": False, "timeout": 30},
            poolclass=NullPool,
            future=True,
        )
        # Ensure tables exist (for existing DB)
        from sentiment_analysis.app.database.models import Base
        Base.metadata.create_all(bind=_engine)

    # --------------------------------------------------------------
    # 2️⃣ Attempt WAL mode (non‑critical)
    # --------------------------------------------------------------
    try:
        with _engine.begin() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
    except Exception as exc:  # pragma: no cover
        logging.warning("Could not enable WAL mode (%s); continuing with default journal mode.", exc)

    # --------------------------------------------------------------
    # 3️⃣ Build the session factory
    # --------------------------------------------------------------
    _SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=_engine)


def _ensure_ready() -> None:
    """Make sure the engine and session factory are initialised."""
    if _engine is None or _SessionFactory is None:
        _create_engine()


def SessionLocal() -> Session:
    """Return a new SQLAlchemy ``Session``.

    Example usage in the dashboard::

        with SessionLocal() as db:
            # query the DB
            ...
    """
    _ensure_ready()
    return _SessionFactory()  # type: ignore


def get_engine():
    """Return the shared engine, creating it lazily on first call."""
    if _engine is None:
        _create_engine()
    return _engine


def get_db():
    """Yield a ``Session`` – convenient for FastAPI/Streamlit dependencies."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
