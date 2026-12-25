---
type: patch
---
Fix `srv-value-rfc` raising `KeyError`, `TypeError`, or `ValueError` for missing or invalid SRV fields, they are now reported as validation errors
