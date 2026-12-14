# Deploying RentLoop Live (Vercel + Render + Supabase + Google Cloud OAuth)

## Architecture
- **Frontend (Vercel):** Serves `index.html`, `styles.css`, `app.js`, `data.js` and proxies `/api/*` + `/uploads/*` to Render via `vercel.json` (same-origin `HttpOnly; Secure; SameSite=Lax` cookies + CSRF protection).
- **Backend (Render):** Runs FastAPI via `Dockerfile` with health check at `/api/health`.
- **Database (Supabase PostgreSQL):** Persistent Postgres database via `DATABASE_URL` (tables auto-initialize on startup).
- **Auth (Google Cloud OAuth 2.0 + Email/Password):** Authorization Code Flow with PKCE + `state` verification.

---

## Step 1: Push Project to GitHub
```bash
git init
git add .
git commit -m "RentLoop production-ready release"
git branch -M main
git remote add origin https://github.com/<your-username>/rentloop.git
git push -u origin main
```
*(Verify `.env` and `rentloop.db` are NOT committed — `.gitignore` excludes them.)*

---

## Step 2: Create Supabase PostgreSQL Database
1. Go to [supabase.com](https://supabase.com) → **New Project** (`rentloop`).
2. Go to **Project Settings → Database → Connection String → URI** (select **Session pooler** for IPv4 compatibility on Render).
3. Copy the `postgresql://...` URI and replace `[YOUR-PASSWORD]` with your DB password.

---

## Step 3: Deploy Backend on Render
1. Go to [render.com](https://render.com) → **New → Blueprint** (or **Web Service → Docker**) and connect your GitHub repo.
2. Set these Environment Variables in Render:
   - `APP_ENV` = `production`
   - `JWT_SECRET_KEY` = *(auto-generated 64-char secret)*
   - `DATABASE_URL` = *(your Supabase PostgreSQL URI from Step 2)*
   - `FRONTEND_URL` = `https://<your-vercel-app>.vercel.app` *(fill after Step 4)*
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` *(fill after Step 5)*
3. Wait for deploy to succeed and verify `https://<your-render-service>.onrender.com/api/health` returns `{"status":"ok"}`.

---

## Step 4: Deploy Frontend on Vercel
1. Open [vercel.json](./vercel.json) and replace `REPLACE_WITH_YOUR_RENDER_SERVICE.onrender.com` with your actual Render domain, then push to GitHub.
2. Go to [vercel.com](https://vercel.com) → **Add New Project** → import your GitHub repo → click **Deploy** (Framework Preset: **Other**, no build command needed).
3. Open `https://<your-app>.vercel.app` — your site is now live on HTTPS!

---

## Step 5: Enable Google Cloud OAuth 2.0
1. Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials) → **OAuth consent screen** (External) → configure app name **RentLoop**.
2. Go to **Credentials → Create Credentials → OAuth client ID → Web application**:
   - **Authorized JavaScript origins:** `https://<your-app>.vercel.app`
   - **Authorized redirect URIs:** `https://<your-app>.vercel.app/api/auth/google/callback`
3. Copy **Client ID** and **Client Secret** into Render's `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, set `GOOGLE_REDIRECT_URI=https://<your-app>.vercel.app/api/auth/google/callback`, and redeploy Render.
4. Refresh your Vercel site → **"Continue with Google"** will automatically appear in the Sign In modal!
