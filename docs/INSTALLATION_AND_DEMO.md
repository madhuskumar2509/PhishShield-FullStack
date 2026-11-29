# Installation & Live Demonstration Guide

## 1. Prerequisites
- Node.js 20+ and npm
- A Supabase project configured with the SQL migrations in `supabase/migrations/` (see `docs/SUPABASE_SETUP.md`)
- Optional: Python 3.11+ for standalone FastAPI ML service (`ml-service/`)
- Optional: `GEMINI_API_KEY` and `VIRUSTOTAL_API_KEY`

## 2. Running the Platform
```bash
npm install
npm run dev
```
The Express + Vite full-stack server runs on `http://localhost:3000`.

## 3. Running the Standalone Python ML Microservice (Optional)
```bash
cd ml-service
pip install -r requirements.txt
python train.py
uvicorn app:app --host 127.0.0.1 --port 8000
```
Set `ML_SERVICE_URL=http://127.0.0.1:8000` in `.env` so the Node backend delegates predictions to FastAPI. When `ML_SERVICE_URL` is unset, PhishShield runs its native TypeScript Random Forest & Logistic Regression engine trained on `datasets/phishing_urls.csv`.

## 4. Demonstration Walkthrough Script
1. **Landing Page**: Run a live quick scan on `https://paypal.com.verify-account-update-982.top/webapps/mpp/signin` and compare against `https://www.stripe.com/docs/payments/checkout`.
2. **Individual Account Registration & Auth**: Click **Sign In -> Register** to create a personal account via Supabase Auth, verify email if enabled, and log into your isolated Security Command Centre.
3. **URL Scanner & Explainable AI**: Inspect a homograph Punycode URL (`https://xn--pypal-4ve.com/cgi-bin/webscr`), download the authenticated PDF assessment, and inspect it again in your personal **Scan History**.
4. **Account Settings**: Upload a profile avatar (Supabase Storage `avatars` bucket), switch Light/Dark theme, test password change/reset, or export your personal JSON data archive.
5. **BrandGuard, Email/SMS & QuishGuard**: Test lookalike character diffs, inline highlighted email lures, and PNG/JPEG QR image scanning.
6. **Model Intelligence**: Review the held-out confusion matrix and verify `0` overlapping root domains between train and test splits.
7. **ShieldMart Security Lab**: Browse the hardware storefront, complete a synthetic checkout, then switch to **Security Lab Control** to run Vulnerable vs Secured demonstrations across all 7 OWASP/e-commerce modules with per-user progress persistence.
