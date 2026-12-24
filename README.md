# SnapKM License Key System (Tamper-Resistant)

This package adds a server-backed license key system directly to **SnapKM.framework** without needing `SnapKM`'s original source code.

## How It Protects Against Deleting the License Checker

`patched_framework/SnapKM.framework/SnapKM` has **already been patched** for you (both `arm64` and `arm64e` slices):

1. **All 21 startup initializers (`__TEXT,__init_offsets`) inside `SnapKM` were neutralized** to harmless `ret` instructions, so `SnapKM` is completely inert on its own—its menu will **never** initialize or open by itself.
2. **A required `LC_LOAD_DYLIB` (`@rpath/LicenseGate.dylib`) was injected** directly into both Mach-O slices of `SnapKM`, and the old `_CodeSignature` was removed for clean re-signing.
3. **The real 21 `arm64` and 21 `arm64e` initializer offsets were extracted into `server/init_rvas.json`** and are only returned inside an HMAC-SHA256 signed response after a valid license key is verified.

**Result:**
- Delete `LicenseGate.dylib` → iOS `dyld` refuses to load `SnapKM`.
- Delete `LicenseGate.dylib` **and** remove `LC_LOAD_DYLIB` from `SnapKM` → `SnapKM` loads inert and **the menu still never opens**.
- Patch `LicenseGate.dylib` locally to skip the check → without a valid key, the server never sends the 21 initializer RVAs, so **the menu still won't open**.

---

## Step 1: Deploy the Free License Server (Cloudflare Workers + D1)

1. Install dependencies and log in to Cloudflare (free account):
   ```bash
   cd server
   npm install
   npx wrangler login
   ```
2. Create the free D1 database and paste the printed `database_id` into `server/wrangler.toml`:
   ```bash
   npx wrangler d1 create snapkm-licenses
   ```
3. Initialize the database table:
   ```bash
   npm run db:init
   ```
4. Set your two secrets (generate strong random strings—save `SIGNING_SECRET`, you'll need the exact same string in Step 2):
   ```bash
   npx wrangler secret put ADMIN_SECRET
   npx wrangler secret put SIGNING_SECRET
   ```
5. Deploy:
   ```bash
   npm run deploy
   ```
   Copy your deployed URL (e.g. `https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev`).

---

## Step 2: Compile `LicenseGate.dylib` (Choose One Option)

Because compiling iOS `arm64`/`arm64e` binaries requires Apple's iOS SDK, pick whichever option matches your computer:

### Option A — You have a Mac with Xcode (fastest, 1 command)
```bash
cd tweak
chmod +x build_macos.sh
./build_macos.sh "https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev" "YOUR_SIGNING_SECRET"
```
Your finished framework is created at `dist/SnapKM.framework` and `dist/SnapKM.framework.zip`.

### Option B — You do NOT have a Mac (Windows / Linux / iPhone — Free via GitHub Actions)
1. Create a **private** GitHub repository and upload this entire `SnapKM-LicenseSystem` folder (including the hidden `.github/workflows/build-dylib.yml` file).
2. In your GitHub repo, go to **Settings → Secrets and variables → Actions → New repository secret**:
   - Name: `SIGNING_SECRET`
   - Value: the exact `SIGNING_SECRET` you set in Step 1.
3. Go to the **Actions** tab → **Build Licensed SnapKM.framework (macOS Xcode)** → **Run workflow**, enter your Worker URL, and click **Run**.
4. When it finishes (~1 minute), download the **SnapKM-Licensed-Framework** artifact (`SnapKM.framework.zip`).

### Option C — You have Theos installed
```bash
cd tweak
make LG_SERVER_URL="https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev" LG_SIGNING_SECRET="YOUR_SIGNING_SECRET"
cp .theos/obj/LicenseGate.dylib ../patched_framework/SnapKM.framework/LicenseGate.dylib
```

---

## Step 3: Inject into Your `.ipa` and Sign

1. Inject the finished **`SnapKM.framework`** (which contains both the patched `SnapKM` binary and `LicenseGate.dylib`) into your `.ipa` using Sideloadly, ESign, Feather, or `zsign`.
2. **Signer compatibility note:** `SnapKM` loads `@rpath/LicenseGate.dylib`, and `SnapKM` already searches `@loader_path`, `@loader_path/Frameworks`, and `@executable_path/Frameworks`. If your signing tool does not automatically sign nested `.dylib` files inside a `.framework` folder, also drop a copy of `LicenseGate.dylib` into `Payload/<App>.app/Frameworks/LicenseGate.dylib` before signing.

---

## Step 4: Generate & Manage License Keys

- **Web Admin Panel:** Open `https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev/admin` in your browser, enter your `ADMIN_SECRET`, and generate, unbind, or revoke keys.
- **CLI Helper:**
  ```bash
  cd server
  chmod +x manage_keys.sh
  export SERVER_URL="https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev"
  export ADMIN_SECRET="YOUR_ADMIN_SECRET"

  ./manage_keys.sh create 5 30 "Batch 1"   # 5 keys, 30 days each (use 0 for lifetime)
  ./manage_keys.sh list
  ./manage_keys.sh unbind TOOPA-XXXX-XXXX-XXXX
  ./manage_keys.sh revoke TOOPA-XXXX-XXXX-XXXX
  ```

---

## Re-Patching Future Versions of `SnapKM.framework`

```bash
python3 scripts/patch_snapkm.py inspect path/to/SnapKM.framework/SnapKM
python3 scripts/patch_snapkm.py patch path/to/SnapKM.framework patched_framework/SnapKM.framework --rvas-out server/init_rvas.json
```
Then re-deploy `server/` (`npm run deploy`) so the new RVAs are live on your Worker.
