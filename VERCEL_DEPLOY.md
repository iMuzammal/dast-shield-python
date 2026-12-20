# Deploying DAST Shield (Python / Flask) on Vercel + Connecting Hostinger Domain

## Step 1: Deploy to Vercel (1-Click Folder Drag & Drop)
1. Open [vercel.com/new](https://vercel.com/new) (you are already on the Vercel Import screen!).
2. Drag and drop the **`dast-shield-python`** folder from your Desktop onto the Vercel box (or click **"folder"** at the bottom of the box and select `Desktop/dast-shield-python`).
3. Leave Framework Preset as **Other / Flask** and click **Deploy**.
4. Wait ~20 seconds — Vercel will give you a live URL like `https://dast-shield-python.vercel.app`.
5. Test `https://your-vercel-url.vercel.app/api/health` -> should return `"service": "DAST Shield (Python / Flask)"`.

## Step 2: Connect Your Hostinger Domain (`universityprojects.site`) for FREE
1. In Vercel Dashboard -> open your deployed project -> go to **Settings → Domains**.
2. Type `universityprojects.site` (or a subdomain like `python.universityprojects.site` if you want to keep your PHP site too) and click **Add**.
3. Vercel will show the exact DNS record(s) to add:
   - For root domain (`universityprojects.site`): **Type `A`**, Name `@`, Value `76.76.21.21` (use the exact IP Vercel displays).
   - For `www` or subdomain (`python.universityprojects.site`): **Type `CNAME`**, Name `www` (or `python`), Value `cname.vercel-dns.com`.
4. Open **Hostinger hPanel → Domains → `universityprojects.site` → DNS / Nameservers**.
5. Update/Add that `A` / `CNAME` record and click **Save**.
6. Return to Vercel -> click **Refresh** — within 2–5 minutes, Vercel automatically issues a free **HTTPS SSL Certificate** and your Python DAST Shield is LIVE on `https://universityprojects.site`!

