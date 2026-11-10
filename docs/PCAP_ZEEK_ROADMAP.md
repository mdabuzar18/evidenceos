# PCAP and Zeek integration roadmap

## Current boundary

The current event pipeline stores normalized alert and flow features in SQLite. It can inspect CSV-derived rows and flow-level aggregates, but it does not ingest packet captures or Zeek logs. A timeline can relate persisted alert rows by shared endpoints; it cannot claim packet-level causality or reconstruct sessions that were never captured.

## Recommended phased design

1. **Add an immutable capture manifest.** Record artifact UID, original filename, size, media type, SHA-256, acquisition time, actor, source, sensor, timezone, and storage URI. Keep packet bytes local by default. Register the manifest and custody actions in the existing append-only investigation audit chain.
2. **Validate and stage captures.** Accept PCAP and PCAPNG, enforce configurable size limits, preserve the source file unchanged, and run format validation in a background process with a timeout. Never parse untrusted captures in the Qt main thread.
3. **Extract metadata with a pinned `tshark` executable.** Invoke via argument arrays (never a shell string), use a restricted field allowlist, cap output and runtime, record tool version and command options, and persist an extraction manifest. Start with frame time, five tuple, protocol, packet length, TCP flags, DNS question/answer, TLS SNI/version/certificate metadata, and HTTP method/host/path metadata where available. Do not collect payload bytes by default.
4. **Support Zeek logs as a separate ingestion adapter.** Parse `conn.log`, `dns.log`, `http.log`, and `ssl.log` with schema-aware readers that honor `#fields`, `#types`, null markers, and timestamps. Persist original-file hashes and line/record references so each normalized observation can be traced back to its source row.
5. **Normalize without discarding source semantics.** Store extracted observations in an append-only telemetry table with capture UID, source record reference, sensor ID, original timestamp and timezone, normalized UTC timestamp, tuple, direction, protocol, and extraction provenance. Keep packet metadata distinct from existing ML alert rows.
6. **Correlate conservatively.** Join flows to packets by five tuple plus a bounded time window. Store the matching rule, window, record references, and ambiguity count. Do not present a match as identity when NAT, asymmetric routing, clock skew, or tuple reuse makes it ambiguous.
7. **Expose analysis progressively.** Add capture registration and extraction status first, then an expandable packet/Zeek evidence inspector. Run extraction in worker processes and batch SQLite writes. Cache summaries, not large packet payloads. Add cancellation and bounded queueing before enabling large captures.

## Security and resource controls

- No raw PCAP payload is sent to Gemini or another remote model by default. If a future analyst explicitly requests remote interpretation, send only a minimized, reviewed summary and record that operation.
- Treat PCAP and Zeek files as untrusted input. Pin supported tool versions, disable shell expansion, limit memory/CPU/time, and store tool stderr with the extraction record.
- Keep original artifacts immutable and verify their digest before and after extraction. Hashing is tamper evidence within the local trust boundary; a trusted external signature or anchor is needed to detect a privileged rewrite of the entire local database.
- Use streaming readers and bounded batches so large captures do not load into RAM. On an 8 GB MacBook Air, set conservative defaults (for example 100 MB capture batches and one extraction worker) and make limits configurable after profiling.

## Delivery gates

Before implementation, choose artifact storage location and retention policy, supported capture-size ceiling, supported Zeek versions, macOS `tshark` installation/discovery behavior, and whether metadata extraction is opt-in per case. Then implement manifest/custody, adapters, correlation, and UI in separate testable changes. Tests should include malformed input, truncated captures, clock skew, tuple reuse, null Zeek fields, cancellation, and hash verification.
