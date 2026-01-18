# Tarpaulin — Building an App (Flask API) ✅

Short Flask-based REST API used for CS493, Cloud Application Development, final project. This app is a lightweight course management tool that’s an “alternative” to Canvas. Tarpaulin supports user management, avatar uploads to Google Cloud Storage, course management, and enrollment. It uses Google Cloud Datastore for storage and Auth0 for JWT-based authentication.

---

## Table of Contents

- [Overview](#overview)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Running the app](#running-the-app)
- [API endpoints](#api-endpoints)
- [Development notes](#development-notes)

---

## Overview

This repository contains a Flask app (in `building-an-app/main.py`) that implements:

- User management endpoints (protected by JWT)
- Avatar upload/download/delete using Google Cloud Storage
- Course CRUD and enrollment endpoints using Google Cloud Datastore
- Auth0 integration for authentication and a `/users/login` helper to exchange username/password for a token

---

## Requirements 🔧

- Python 3.8+ (3.10/3.11 recommended)
- pip
- Google Cloud project, Datastore and Storage APIs enabled
- Service account JSON key with access to Datastore and Storage (set via `GOOGLE_APPLICATION_CREDENTIALS`)
- Auth0 account + Application (to obtain CLIENT_ID, CLIENT_SECRET, and DOMAIN)

Dependencies are listed in `building-an-app/requirements.txt`.

---

## Quick start (local)

1. Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1  # PowerShell
```

2. Install dependencies:

```powershell
pip install -r building-an-app/requirements.txt
```

3. Configure Google Cloud and Auth0 (see next section).

4. Run the app:

```powershell
python building-an-app/main.py
```

The server will listen on http://127.0.0.1:8080 by default.

---

## Configuration ⚙️

- Google Cloud credentials: point the environment variable to your service account key:

  - PowerShell example: `$env:GOOGLE_APPLICATION_CREDENTIALS = 'C:\path\to\service-account.json'`

- Auth0 settings: enter values via the environment for:

  - `CLIENT_ID`, `CLIENT_SECRET`, `DOMAIN`

- Avatar bucket: `AVATAR_BUCKET` is set to `cs493_hw6_users_avatar` in `main.py`. Ensure that bucket exists in your Google Cloud project, or update the constant to match an existing bucket.

---

## API Endpoints (summary) 📚

All endpoints expect JSON unless noted. Most protected endpoints require an Authorization header with a Bearer JWT from Auth0.

- GET `/` — Basic welcome message (`Please navigate to /users`)

Users & Avatars

- GET `/users` — Returns users (admin only)
- GET `/users/<id>` — Return a single user; accessible to admin or the user themself
- POST `/users/<id>/avatar` — Upload avatar (`multipart/form-data`, field name `file`)
- GET `/users/<id>/avatar` — Download avatar image
- DELETE `/users/<id>/avatar` — Delete avatar
- POST `/users/login` — Exchange username/password with Auth0 to get a token. Request JSON: `{ "username": "...", "password": "..." }`. Response: `{ "token": "<id_token>" }`

Courses & Enrollment

- POST `/courses` — Create course (admin only). Required fields: `subject`, `number`, `title`, `term`, `instructor_id`
- GET `/courses` — List courses. Supports `?limit=` and `?offset=` query params
- GET `/courses/<id>` — Get course by id
- PUT `/courses/<id>` — Update course (admin only)
- DELETE `/courses/<id>` — Delete course (admin only)
- PATCH `/courses/<id>/students` — Update enrollment. Body: `{ "add": [...], "remove": [...] }`
- GET `/courses/<id>/students` — Return list of enrolled student IDs (admin or instructor)

Misc

- GET `/decode` — Decodes the JWT supplied in the Authorization header and returns its payload

Error responses use JSON constants defined in `main.py` such as `ERROR_INVALID_400`, `UNAUTHORIZED_401`, `NO_PERMISSION_403`, `ERROR_NOT_FOUND_404`, `ERROR_INVALID_409`.

---

## Development notes & tips 💡

- Consider refactoring `CLIENT_ID`, `CLIENT_SECRET`, `DOMAIN`, and other config values to read from environment variables for better security and deployment flexibility.
- If you need to debug HTTP requests, use a tool like Postman (a Postman collection is available in `Doc/`).

---

If you'd like, I can also:

- add a `.env`-based config loader and update `main.py` to read secrets from environment variables

---

© CS493 Tarpaulin
