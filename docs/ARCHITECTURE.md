# PhishShield System Architecture

## 1. High-Level Layers
- **Frontend (`src/`)**: React 19 + TypeScript + Vite + Tailwind CSS v4 + Recharts + Cytoscape.js. Uses `@supabase/supabase-js` (`src/lib/supabase.ts`) for Supabase Auth session persistence, password recovery, email verification flows, and profile avatar uploads (`avatars` Storage bucket).
- **Backend API (`server.ts`, `server/`)**: Node.js + Express 4 REST API enforcing Helmet headers, strict CORS, origin-checked CSRF protection, `express-rate-limit`, Zod input validation, and server-side verification of Supabase Auth Bearer JWTs (`verifySupabaseAccessToken`).
- **Database Layer (`supabase/migrations/`, `server/db/repository.ts`)**: Supabase PostgreSQL with Row Level Security (`auth.uid()`), normalized relational tables (`profiles`, `user_settings`, `scans`, `threat_reports`, `notifications`, `lab_progress`, `message_scans`, `qr_scans`, `audit_logs`), foreign keys, indexes, and automatic profile/settings triggers on `auth.users`.
- **Machine Learning (`ml-service/` & `server/ml/`)**: 18 lexical & structural URL features trained on `datasets/phishing_urls.csv` using a domain-grouped 75/25 split (zero overlapping root domains between train and test). Supports standalone Python FastAPI + scikit-learn (`ml-service/`) via `ML_SERVICE_URL` or the native TypeScript Random Forest + Logistic Regression engine (`server/ml/engine.ts`).
- **External Integrations (`server/services/`)**:
  - **Gemini API (`@google/genai`)**: Server-side Explainable AI Security Analyst with strict `<untrusted_scan_data>` delimiters and deterministic rule-based fallback.
  - **VirusTotal v3 & RDAP**: Domain reputation and registration metadata with TTL memory caching, strictly guarded by SSRF checks (`server/utils/ssrf.ts`).
