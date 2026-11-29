# PhishShield — Intelligent Phishing Detection & E-Commerce Security Platform

**Live Application:** [https://phishshield-1.ai.studio](https://phishshield-1.ai.studio)

PhishShield is a full-stack cybersecurity platform for phishing detection, brand impersonation analysis, threat intelligence graphing, and interactive e-commerce security training (**ShieldMart**). It pairs a React + TypeScript frontend and an Express API backend with **Supabase** (PostgreSQL, Auth, Row Level Security, Storage) and a hybrid **Machine Learning + Heuristic + Threat Intelligence** detection pipeline.

---

## Table of Contents

- [Core Features](#core-features)
- [System Architecture](#system-architecture)
- [Repository Structure](#repository-structure)
- [Security & Secret Hygiene](#security--secret-hygiene)
- [Local Installation & Setup](#local-installation--setup)
- [Optional: Python FastAPI ML Microservice](#optional-python-fastapi-ml-microservice)
- [Verification & Scripts](#verification--scripts)
- [Additional Documentation](#additional-documentation)

---

## Core Features

- **Hybrid Phishing URL Scanner**: Combines 20+ lexical/structural ML URL features, BrandGuard impersonation checks, heuristic risk scoring, VirusTotal v3 reputation lookups, RDAP/DNS context, and Explainable AI summaries with sensitive credential/token URL redaction before storage.
- **Machine Learning Intelligence (`ml-service/` & `server/ml/`)**: Evaluates Random Forest, Logistic Regression, and Gradient Boosting using a domain-grouped train/test split (`0` overlapping root domains) and provides SHAP-style feature attributions, ROC-AUC, precision, recall, F1-score, FPR/FNR, and confusion matrix telemetry.
- **BrandGuard**: Detects typosquatting, homograph/Punycode spoofing, character substitution lookalikes, and deceptive subdomain impersonation against verified brand domains.
- **Email & SMS Analyzer**: Inspects suspicious message lures, urgency patterns, and embedded URLs with inline span highlighting without persisting raw private message bodies.
- **QuishGuard QR Scanner**: Validates PNG/JPEG uploads server-side (up to 2 MB) and decodes QR payloads using `jsqr` with safe, non-redirecting URL inspection.
- **Threat Intelligence Workspace**: Interactive Cytoscape.js domain-to-infrastructure graph combining VirusTotal v3 (when configured), public RDAP registration records, and DNS lookups behind strict SSRF validation.
- **Personalized Security Command Centre & Scan History**: User-scoped KPIs, risk distributions, searchable/filterable scan history, and authenticated CSV and PDF (`pdfkit`) report exports.
- **ShieldMart & Security Lab**: Realistic hardware storefront paired with 7 controlled vulnerability simulations (XSS, Injection, Broken Access Control, Weak Auth, Insecure Sessions, Missing Validation, Security Misconfiguration) with per-user progress tracking.
- **Supabase Auth, Account Management & Admin Controls**: Email verification, password recovery (`/reset-password`), private profile avatar uploads (`avatars` Storage bucket), Light/Dark theme persistence, JSON personal data export, confirmed account deletion, and RLS-enforced administrator moderation.

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│  React 19 + TypeScript + Vite + Tailwind CSS v4 + Recharts + Cytoscape│
│  • Supabase JS Auth & Storage client (publishable key only)          │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ HTTPS + Bearer JWT
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Node.js + Express REST API (`server.ts`, `server/`)                 │
│  • Helmet, CORS allowlist, Origin CSRF guard, Rate Limiting, Zod     │
│  • Hybrid Risk Engine (`server/ml/engine.ts`, `urlAnalyzer.ts`)      │
│  • Server-side proxies: Gemini AI, VirusTotal v3, RDAP/DNS (SSRF)    │
└───────────┬───────────────────────────────┬──────────────────────────┘
            │                               │ x-ml-api-key (HTTPS)
            ▼                               ▼
┌───────────────────────────┐   ┌──────────────────────────────────────┐
│  Supabase Cloud           │   │  Python FastAPI ML Service (`ml-service/`) │
│  • PostgreSQL + RLS       │   │  • Scikit-learn + Joblib + SHAP      │
│  • Auth (`auth.uid()`)    │   │  • /health, /predict, /metrics,      │
│  • Private `avatars`      │   │    /model-info (optional remote URL) │
└───────────────────────────┘   └──────────────────────────────────────┘
```

- When `ML_SERVICE_URL` is configured, the Express backend delegates inference and metrics to the standalone Python FastAPI microservice using the server-side `x-ml-api-key` header.
- When `ML_SERVICE_URL` is unset or unreachable, PhishShield transparently reports the remote status and runs its local TypeScript ensemble trained from `datasets/phishing_urls.csv` (never fabricating remote results).

---

## Repository Structure

```text
.
├── src/                    # React 19 frontend pages, components, AuthContext, API client
├── server/                 # Express routes, middleware, Supabase repository, ML engine, tests
├── server.ts               # Unified Express + Vite (dev) / static dist (prod) entrypoint
├── ml-service/             # Standalone Python FastAPI + Scikit-learn + SHAP microservice
├── datasets/               # Curated phishing/benign URL dataset & dataset documentation
├── supabase/               # Versioned SQL migrations & consolidated COMPLETE_MIGRATION.sql
├── docs/                   # Architecture, API, Supabase setup, ML deployment, and demo guides
├── .github/workflows/      # CI pipeline (lint, Node tests, build, Python ML tests)
├── .env.example            # Safe environment template (no secrets)
└── package.json            # Scripts & dependencies
```

---

## Security & Secret Hygiene

- **Zero Secrets in Source or Git**: `.gitignore` excludes `.env`, `.env.*` (while keeping `.env.example` templates), `node_modules/`, build outputs, private keys (`*.pem`, `*.key`), credential files, and Python virtual environments/artifacts.
- **Strict Client/Server Boundary**: `SUPABASE_SECRET_KEY`, `GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, and `ML_SERVICE_API_KEY` are read strictly on the server via `process.env` and are never exposed in `VITE_*` variables or browser bundles.
- **Database Isolation**: Supabase PostgreSQL enforces Row Level Security (`auth.uid()`) across all user tables, privilege-escalation guard triggers on roles/notifications, and per-user folder policies in the private `avatars` Storage bucket.
- **Input & Network Protections**: Server-side Zod validation, URL credential/token redaction prior to persistence, SSRF IP/loopback/metadata blocking on external lookups, and Express rate limiting.

---

## Local Installation & Setup

### Prerequisites
- **Node.js 20+** and **npm** (or **Bun**)
- A **Supabase** project ([supabase.com](https://supabase.com))
- *(Optional)* **Python 3.11+** for running `ml-service/` locally
- *(Optional)* **Gemini API key** and **VirusTotal v3 API key**

### 1. Clone & Install Dependencies
```bash
git clone <your-github-repo-url>
cd phishshield
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` (never commit `.env`):
```bash
cp .env.example .env
```

Fill in your values in `.env`:
- `VITE_SUPABASE_URL` / `SUPABASE_URL` — Supabase Project URL (`https://<project-ref>.supabase.co`)
- `VITE_SUPABASE_PUBLISHABLE_KEY` / `SUPABASE_PUBLISHABLE_KEY` — Supabase publishable (`anon`) key
- `SUPABASE_SECRET_KEY` — Supabase service-role / secret key (**server-side only**)
- `PUBLIC_APP_URL` / `VITE_PUBLIC_APP_URL` — Public site URL for auth/recovery redirects (e.g. `http://localhost:3000` locally or `https://phishshield-1.ai.studio` in production)
- *(Optional)* `GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ML_SERVICE_URL`, `ML_SERVICE_API_KEY`

### 3. Initialize Supabase Schema & Auth Redirects
1. Open your Supabase Dashboard **SQL Editor**, paste the contents of `supabase/COMPLETE_MIGRATION.sql`, and run it.
2. In **Authentication → URL Configuration**:
   - Set **Site URL** to your deployment URL (e.g. `https://phishshield-1.ai.studio` or `http://localhost:3000`).
   - Add Redirect URLs such as `https://phishshield-1.ai.studio/` and `https://phishshield-1.ai.studio/reset-password` (plus `http://localhost:3000/**` for local dev).

See [`docs/SUPABASE_SETUP.md`](docs/SUPABASE_SETUP.md) for detailed instructions.

### 4. Start the Application
```bash
npm run dev
```
The Express + Vite application starts on `http://localhost:3000`.

For a production build:
```bash
npm run build
npm start
```

---

## Optional: Python FastAPI ML Microservice

```bash
cd ml-service
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python train_model.py
uvicorn main:app --host 0.0.0.0 --port 8000
```
Set `ML_SERVICE_URL=http://127.0.0.1:8000` (and `ML_SERVICE_API_KEY` if configured) in the root `.env` file. See [`docs/ML_DEPLOYMENT.md`](docs/ML_DEPLOYMENT.md) for full training and cloud deployment steps.

---

## Verification & Scripts

| Command | Purpose |
| :--- | :--- |
| `npm run dev` | Start unified Express + Vite development server on port `3000` |
| `npm run lint` | Run TypeScript typechecking (`tsc --noEmit`) |
| `npm test` | Run backend, security, ML, and auth recovery tests |
| `npm run build` | Build production frontend bundle (`dist/`) |
| `npm run check:db` | Verify live Supabase PostgreSQL connectivity |

---

## Additional Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Layer architecture and component overview
- [`docs/SUPABASE_SETUP.md`](docs/SUPABASE_SETUP.md) — Database migrations, RLS, Storage, and Auth setup
- [`docs/API.md`](docs/API.md) — REST API endpoint reference
- [`docs/ML_DEPLOYMENT.md`](docs/ML_DEPLOYMENT.md) — Python ML training, evaluation, and deployment guide
- [`docs/INSTALLATION_AND_DEMO.md`](docs/INSTALLATION_AND_DEMO.md) — Walkthrough script and demonstration scenarios
