from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings
from app.database.base import Base

# SQLite configuration
connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db() -> None:
    # Import all models to ensure they are registered with metadata
    import app.models.entities  # noqa: F401
    Base.metadata.create_all(bind=engine)

    # Lightweight SQLite migration for existing databases
    if settings.DATABASE_URL.startswith("sqlite"):
        from sqlalchemy import text
        with engine.connect() as conn:
            try:
                res = conn.execute(text("PRAGMA table_info(investigations)"))
                existing_cols = {row[1] for row in res.fetchall()}
                new_cols = [
                    ("rounds_count", "INTEGER DEFAULT 1"),
                    ("max_rounds", "INTEGER DEFAULT 2"),
                    ("termination_reason", "VARCHAR(128) DEFAULT 'single_round_evaluation'"),
                    ("human_review_status", "VARCHAR(32) DEFAULT 'pending_review'"),
                    ("human_reviewer_notes", "TEXT"),
                    ("reviewed_at", "DATETIME"),
                ]
                for col_name, col_type in new_cols:
                    if col_name not in existing_cols:
                        conn.execute(text(f"ALTER TABLE investigations ADD COLUMN {col_name} {col_type}"))
                conn.commit()
            except Exception:
                pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
