# Request Integrity API

Validate, sanitize, and risk-score incoming data in real time.

## Why this exists

Every application needs to protect itself from bad input — malformed data, injection attacks, and unsafe user input.

Instead of writing and maintaining that logic yourself, call this API on every request.

---

## What it does

- Detects SQL injection and XSS patterns
- Validates input fields (email, text, IP)
- Returns a risk score and structured signals
- Provides sanitized, safe-to-use output
- Supports strict and lenient enforcement modes

---

## Endpoint

`POST /v1/analyze`

---

## Example Request

```json
{
  "input": {
    "email": "bad@@email",
    "text": "<script>alert(1)</script>",
    "name": "John"
  },
  "mode": "strict"
}
