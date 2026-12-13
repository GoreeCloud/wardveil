# Development event wire boundary

Event and EventInput use flat JSON objects with string values, including
RFC3339 timestamps. Reject invalid UTF-8 before decoding and reject non-string
values, even null, before typed validation. Existing Unicode-folded duplicate
key detection, unknown-field refusal and typed value validation remain.
The same boundary is used for HTTP ingestion and persisted JSONL recovery.
No new security authority, production data migration, authentication or
external threat detection is introduced. Escaped Unicode scalar handling and
production schema evolution need separate qualification.


## Cross-draft compatibility correction

A disposable combined tree of the event-wire candidate and Trivy evidence
PR #50 initially rejected its valid signed report fixture: the generic object
validator had acquired event-only string constraints. Keep the generic
top-level JSON duplicate/malformed/UTF-8 checks separate from the stricter
event-only shape check. HTTP and JSONL recovery use the strict event function;
Trivy retains the generic check on root, result and finding objects followed
by its own typed schema validation. Neither boundary weakens duplicate-key
or malformed-input refusal. This is a source compatibility fix, not release
admission or production authorization. Rollback is a reviewed revert of this
commit; do not admit the incompatible drafts together without correction.
