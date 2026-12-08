# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `phishing-email-analyzer`.
- Added `.eml` MIME parser for headers, authentication results, HTML anchors, and attachments.
- Added SPF/DKIM/DMARC alignment evaluator, display-name brand spoofing checks, and Return-Path mismatch checks.
- Added link analyzer flagging punycode lookalikes, raw IP hosts, anchor-text mismatches, shorteners, and optional URL reputation lookups.
- Added Rich CLI (`phish-scan`) and FastAPI inspection web UI.
