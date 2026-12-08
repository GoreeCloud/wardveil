# Development event wire boundary

Event and EventInput use flat JSON objects with string values, including
RFC3339 timestamps. Reject invalid UTF-8 before decoding and reject non-string
values, even null, before typed validation. Existing Unicode-folded duplicate
key detection, unknown-field refusal and typed value validation remain.
The same boundary is used for HTTP ingestion and persisted JSONL recovery.
No new security authority, production data migration, authentication or
external threat detection is introduced. Escaped Unicode scalar handling and
production schema evolution need separate qualification.
