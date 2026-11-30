# Risky Flows – Fix Tracker

- [x] Persist approved SOAR approvals across restarts
- [x] Correct private-IP classification in dynamic risk scoring
- [x] Block unsafe redirects / NameError in threat-intel SSRF guard
- [x] Parse ISO timestamps with `Z` in events API
- [x] Close path traversal in static file serving
- [x] Close path traversal in dataset downloads
- [x] Replace disabled assertions in lock heartbeat
- [x] Return 404 instead of assertion error for unknown compliance framework
- [x] Handle null panels in dashboard update
- [x] Guard null RAG vectorizer in assistant
- [x] Add SSRF guard to threat-intel feed fetches
- [x] Log vault migration failures instead of swallowing
- [x] Log audit rollback failures instead of swallowing
- [x] Log swallowed exceptions in system status endpoints
- [x] Log event-log handle close failures
- [x] Log holdout cleanup failures instead of swallowing
- [x] Single-tenant exposure documented + startup warning (full tenant isolation is architectural)
- [x] SOAR `block_ip` TTL / expiry and auto-unblock
- [x] Agent key revocation (runtime) - rotation/attestation still pending
- [x] ML hold-out validation and promotion gate enforcement
- [x] Backup restore drill automation
- [x] Paging configuration validation at startup
"