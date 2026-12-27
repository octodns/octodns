---
type: patch
---
Fix `srv-value-rfc` raising exceptions for missing or invalid SRV fields, they are now reported as validation errors. It also now rejects empty, malformed, and single-label (e.g. `localhost.`) targets, as `srv-value` does
