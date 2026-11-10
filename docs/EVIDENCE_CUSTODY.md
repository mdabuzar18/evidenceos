# Evidence custody and review history

EVIDENCEOS now records custody actions and analyst verdict changes as append-only
events in an investigation-scoped SHA-256 hash chain. SQLite triggers reject
ordinary `UPDATE` and `DELETE` statements against the audit, review-action, and
artifact tables. The current `investigations.human_review_status` fields remain
a compatibility projection of the latest decision; the review-action table is
the history.

## Current evidence snapshot boundary

`EvidenceArtifact` currently snapshots the UTF-8 bytes of a persisted
`EvidenceRecord.original_record_json` value. It does not ingest or preserve the
original CSV file, PCAP, Zeek log, or packet bytes. Snapshots are limited to 1
MiB. Their SHA-256 digest and byte count are independently checkable from the
custody endpoint.

Custody and review API routes are available under `/api/v1/investigations/{id}`:

- `POST /review-actions` and `GET /review-actions`
- `GET /audit`
- `POST /evidence/{evidence_uid}/custody`
- `GET /evidence/{evidence_uid}/custody`

## Forensic limits

A SHA-256 chain and SQLite triggers make ordinary record changes detectable;
they do not prove that a source was authentic or that a named actor was the
person at the keyboard. The application does not yet provide user
authentication, cryptographic signing, externally anchored checkpoints,
encrypted artifact storage, or original-file ingestion. The desktop records an
OS account label; API-originated events are labeled `api_client`. A database
administrator able to rewrite the database and remove its triggers can replace
the whole chain, so this is tamper-evident local audit history, not a signed
forensic seal.

New tables are created additively by SQLAlchemy. A numbered SQLite migration
registry applies the immutability triggers and records applied versions in
`schema_migrations`.
