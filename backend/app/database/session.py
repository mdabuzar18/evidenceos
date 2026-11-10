from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings
from app.database.base import Base
from app.database.migrations import run_sqlite_migrations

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

                # Lightweight migration for domain_reputation_records
                res_dom = conn.execute(text("PRAGMA table_info(domain_reputation_records)"))
                existing_dom_cols = {row[1] for row in res_dom.fetchall()}
                if existing_dom_cols:
                    new_dom_cols = [
                        ("url", "VARCHAR(512)"),
                        ("result_state", "VARCHAR(64) DEFAULT 'UNKNOWN'"),
                        ("threat_types_json", "TEXT DEFAULT '[]'"),
                        ("matched_urls_json", "TEXT DEFAULT '[]'"),
                        ("cache_duration", "VARCHAR(32) DEFAULT '300s'"),
                    ]
                    for col_name, col_type in new_dom_cols:
                        if col_name not in existing_dom_cols:
                            conn.execute(text(f"ALTER TABLE domain_reputation_records ADD COLUMN {col_name} {col_type}"))

                conn.commit()
            except Exception:
                pass
        run_sqlite_migrations(engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
