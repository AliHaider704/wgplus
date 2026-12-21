# Privacy & Transparency

Error reporting is **opt-in and off by default**. When enabled (or when you tap Send), a sanitized report (device model, OS, app state, relay counters; no messages, contacts, phone numbers or tokens) is uploaded to Cloud Firestore project `wgplus-qa`. Nothing else is sent. Analytics and ads are never used. This supersedes any older "zero telemetry" wording. Declining keeps automatic uploads disabled; the consent prompt intentionally re-appears on launch until explicit opt-in so users can still opt in to report blocks or crashes.
