"""Small, explicit SQLite schema migration registry.

SQLAlchemy create_all creates newly introduced tables; this registry handles
SQLite objects and future additive migrations that create_all cannot manage.
"""
from sqlalchemy import text
from sqlalchemy.engine import Engine


def _migration_1_append_only_audit(connection) -> None:
    for table in ("investigation_audit_events", "analyst_review_actions", "evidence_artifacts"):
        trigger_prefix = f"trg_{table}_immutable"
        connection.execute(text(
            f"CREATE TRIGGER IF NOT EXISTS {trigger_prefix}_update "
            f"BEFORE UPDATE ON {table} BEGIN "
            "SELECT RAISE(ABORT, 'append-only forensic record'); END"
        ))
        connection.execute(text(
            f"CREATE TRIGGER IF NOT EXISTS {trigger_prefix}_delete "
            f"BEFORE DELETE ON {table} BEGIN "
            "SELECT RAISE(ABORT, 'append-only forensic record'); END"
        ))


def _migration_2_investigation_execution_history(connection) -> None:
    """Protect append-only replay events; new run tables are additive via create_all."""
    connection.execute(text(
        "CREATE TRIGGER IF NOT EXISTS trg_execution_events_immutable_update "
        "BEFORE UPDATE ON investigation_execution_events BEGIN "
        "SELECT RAISE(ABORT, 'append-only execution event'); END"
    ))
    connection.execute(text(
        "CREATE TRIGGER IF NOT EXISTS trg_execution_events_immutable_delete "
        "BEFORE DELETE ON investigation_execution_events BEGIN "
        "SELECT RAISE(ABORT, 'append-only execution event'); END"
    ))


def _migration_3_dataset_provenance_and_integrity(connection) -> None:
    """Add provenance and synthetic tracking columns to datasets table."""
    # Check existing columns in datasets
    result = connection.execute(text("PRAGMA table_info(datasets)")).fetchall()
    existing_cols = {row[1] for row in result}

    if "is_synthetic" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN is_synthetic BOOLEAN DEFAULT 0 NOT NULL"))
    if "sha256_hash" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN sha256_hash VARCHAR(64)"))
    if "dataset_type" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN dataset_type VARCHAR(64) DEFAULT 'unknown' NOT NULL"))
    if "provenance_json" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN provenance_json TEXT DEFAULT '{}'"))

    # Backfill synthetic flag for existing sample datasets
    connection.execute(text(
        "UPDATE datasets SET is_synthetic = 1 WHERE "
        "LOWER(name) LIKE '%synthetic%' OR LOWER(name) LIKE '%sample%' "
        "OR LOWER(filename) LIKE '%sample%'"
    ))


def _migration_4_universal_dataset_architecture(connection) -> None:
    """Add adapter_id, adapter_version, telemetry_type, and feature_schema_hash columns to datasets."""
    result = connection.execute(text("PRAGMA table_info(datasets)")).fetchall()
    existing_cols = {row[1] for row in result}

    if "adapter_id" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN adapter_id VARCHAR(64) DEFAULT 'generic_tabular' NOT NULL"))
    if "adapter_version" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN adapter_version VARCHAR(32) DEFAULT '1.0.0' NOT NULL"))
    if "telemetry_type" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN telemetry_type VARCHAR(64) DEFAULT 'network_flow' NOT NULL"))
    if "feature_schema_hash" not in existing_cols:
        connection.execute(text("ALTER TABLE datasets ADD COLUMN feature_schema_hash VARCHAR(64)"))

    # Backfill existing datasets based on dataset_type
    connection.execute(text(
        "UPDATE datasets SET adapter_id = 'cicids2017', telemetry_type = 'network_flow' WHERE dataset_type = 'cicids2017'"
    ))
    connection.execute(text(
        "UPDATE datasets SET adapter_id = 'unsw_nb15', telemetry_type = 'network_flow' WHERE dataset_type = 'unsw_nb15'"
    ))


def _migration_5_alert_indexes(connection) -> None:
    """Create indexes on high-cardinality Alert triage and correlation columns."""
    connection.execute(text("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS idx_alerts_dst_ip ON alerts(dst_ip)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)"))


_MIGRATIONS = (
    (1, "append_only_audit_records", _migration_1_append_only_audit),
    (2, "persist_investigation_execution_history", _migration_2_investigation_execution_history),
    (3, "dataset_provenance_and_integrity", _migration_3_dataset_provenance_and_integrity),
    (4, "universal_dataset_architecture", _migration_4_universal_dataset_architecture),
    (5, "alert_query_indexes", _migration_5_alert_indexes),
)


def run_sqlite_migrations(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, name VARCHAR(128) NOT NULL, "
            "applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        ))
        applied = {
            row[0] for row in connection.execute(
                text("SELECT version FROM schema_migrations")
            ).fetchall()
        }
        for version, name, migration in _MIGRATIONS:
            if version in applied:
                continue
            migration(connection)
            connection.execute(
                text("INSERT INTO schema_migrations(version, name) VALUES (:version, :name)"),
                {"version": version, "name": name},
            )
