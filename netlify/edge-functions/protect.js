// Netlify Edge Function: Server-Side Password Protection for Kidz Brain Academy
// Intercepts every request on Netlify's edge servers BEFORE any HTML file is served.
// Set SITE_PASSWORD in Netlify Dashboard -> Site configuration -> Environment variables.

const COOKIE_NAME = "kba_session";
const COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365; // 1 year
const PUBLIC_PATHS = new Set(["/app.png", "/favicon.ico"]);

const encoder = new TextEncoder();

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function getSigningKey(sitePassword) {
  const customSecret = Netlify.env.get("AUTH_SECRET") || "";
  // Binding the signing key to SITE_PASSWORD means changing SITE_PASSWORD in Netlify
  // automatically invalidates every previously issued browser session cookie.
  const material = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`${sitePassword}::${customSecret}::kba-edge-auth-v1`)
  );
  return crypto.subtle.importKey(
    "raw",
    material,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSessionToken(sitePassword) {
  const key = await getSigningKey(sitePassword);
  const issuedAt = String(Date.now());
  const payload = `kba-v1:${issuedAt}`;
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload)));
  return `${issuedAt}.${bytesToBase64Url(sig)}`;
}

async function verifySessionToken(token, sitePassword) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [issuedAt, sigB64] = parts;
  if (!/^\d{10,16}$/.test(issuedAt)) return false;

  try {
    const key = await getSigningKey(sitePassword);
    const sigBytes = base64UrlToBytes(sigB64);
    const payload = `kba-v1:${issuedAt}`;
    return await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(payload));
  } catch {
    return false;
  }
}

// Constant-time password comparison using ephemeral HMAC-SHA256
async function verifyPasswordConstantTime(input, expected) {
  if (typeof input !== "string" || typeof expected !== "string") return false;
  const ephemeralKey = await crypto.subtle.generateKey(
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const [a, b] = await Promise.all([
    crypto.subtle.sign("HMAC", ephemeralKey, encoder.encode(input)),
    crypto.subtle.sign("HMAC", ephemeralKey, encoder.encode(expected)),
  ]);
  const aBytes = new Uint8Array(a);
  const bBytes = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("cookie") || "";
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(pair.slice(idx + 1).trim());
    }
  }
  return null;
}

function buildCookieHeader(value, isHttps, maxAge) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) parts.push("Secure");
  return parts.join("; ");
}

function renderGatePage({ notConfigured = false } = {}) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>Protected Access - Kidz Brain Academy</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-main: #f8fafc;
            --surface: #ffffff;
            --border-light: #e2e8f0;
            --border-focus: #2563eb;
            --text-main: #0f172a;
            --text-muted: #64748b;
            --primary: #2563eb;
            --primary-hover: #1d4ed8;
            --primary-soft: #eff6ff;
            --danger: #dc2626;
            --danger-bg: #fef2f2;
            --danger-border: #fecaca;
            --warn-bg: #fffbeb;
            --warn-border: #fde68a;
            --warn-text: #92400e;
        }

        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background-color: var(--bg-main);
            background-image:
                radial-gradient(at 15% 15%, rgba(37, 99, 235, 0.08) 0px, transparent 50%),
                radial-gradient(at 85% 85%, rgba(59, 130, 246, 0.08) 0px, transparent 50%);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
            -webkit-font-smoothing: antialiased;
        }

        .gate-card {
            width: 100%;
            max-width: 420px;
            background: var(--surface);
            border: 1px solid var(--border-light);
            border-radius: 20px;
            padding: 36px 32px 30px;
            box-shadow: 0 20px 50px -12px rgba(15, 23, 42, 0.08), 0 4px 12px -2px rgba(15, 23, 42, 0.04);
            animation: fadeIn 0.28s ease-out;
        }

        .brand-header {
            display: flex;
            flex-direction: column;
            align-items: center;
            text-align: center;
            margin-bottom: 28px;
        }

        .brand-logo {
            width: 72px;
            height: 72px;
            border-radius: 16px;
            object-fit: cover;
            margin-bottom: 16px;
            box-shadow: 0 8px 20px -4px rgba(37, 99, 235, 0.18);
            border: 1px solid var(--border-light);
        }

        .shield-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.7px;
            color: var(--primary);
            background: var(--primary-soft);
            border: 1px solid #dbeafe;
            padding: 4px 10px;
            border-radius: 999px;
            margin-bottom: 12px;
        }

        .brand-header h1 {
            font-size: 22px;
            font-weight: 800;
            letter-spacing: -0.4px;
            color: var(--text-main);
            margin-bottom: 6px;
        }

        .brand-header p {
            font-size: 14px;
            color: var(--text-muted);
            line-height: 1.5;
        }

        .form-group {
            margin-bottom: 18px;
        }

        .form-label {
            display: block;
            font-size: 13px;
            font-weight: 600;
            color: var(--text-main);
            margin-bottom: 8px;
        }

        .input-shell {
            position: relative;
            display: flex;
            align-items: center;
        }

        .input-icon {
            position: absolute;
            left: 14px;
            color: var(--text-muted);
            display: flex;
            pointer-events: none;
        }

        .password-input {
            width: 100%;
            height: 46px;
            padding: 0 44px 0 42px;
            font-family: inherit;
            font-size: 14px;
            font-weight: 500;
            color: var(--text-main);
            background: #f8fafc;
            border: 1.5px solid var(--border-light);
            border-radius: 12px;
            outline: none;
            transition: all 0.18s ease;
        }

        .password-input:hover { border-color: #cbd5e1; }

        .password-input:focus {
            background: #ffffff;
            border-color: var(--border-focus);
            box-shadow: 0 0 0 4px rgba(37, 99, 235, 0.12);
        }

        .toggle-btn {
            position: absolute;
            right: 10px;
            width: 32px;
            height: 32px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: transparent;
            border: none;
            border-radius: 8px;
            color: var(--text-muted);
            cursor: pointer;
            transition: color 0.15s ease, background 0.15s ease;
        }

        .toggle-btn:hover {
            color: var(--text-main);
            background: #e2e8f0;
        }

        .alert-box {
            display: none;
            align-items: flex-start;
            gap: 8px;
            padding: 11px 13px;
            margin-bottom: 16px;
            border-radius: 10px;
            background: var(--danger-bg);
            border: 1px solid var(--danger-border);
            color: var(--danger);
            font-size: 13px;
            font-weight: 500;
            line-height: 1.4;
        }

        .alert-box.show { display: flex; }

        .setup-box {
            padding: 14px 16px;
            border-radius: 12px;
            background: var(--warn-bg);
            border: 1px solid var(--warn-border);
            color: var(--warn-text);
            font-size: 13px;
            line-height: 1.55;
        }

        .setup-box code {
            background: rgba(146, 64, 14, 0.1);
            padding: 1px 6px;
            border-radius: 4px;
            font-weight: 700;
        }

        .unlock-btn {
            width: 100%;
            height: 46px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            background: var(--primary);
            color: #ffffff;
            border: none;
            border-radius: 12px;
            font-family: inherit;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.18s ease, transform 0.12s ease, box-shadow 0.18s ease;
            box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25);
        }

        .unlock-btn:hover:not(:disabled) {
            background: var(--primary-hover);
            box-shadow: 0 6px 16px rgba(37, 99, 235, 0.32);
        }

        .unlock-btn:active:not(:disabled) { transform: scale(0.99); }
        .unlock-btn:disabled { opacity: 0.7; cursor: not-allowed; }

        .spinner {
            display: none;
            width: 16px;
            height: 16px;
            border: 2px solid rgba(255, 255, 255, 0.35);
            border-top-color: #ffffff;
            border-radius: 50%;
            animation: spin 0.7s linear infinite;
        }

        .unlock-btn.loading .spinner { display: inline-block; }

        .gate-footer {
            margin-top: 22px;
            padding-top: 18px;
            border-top: 1px solid var(--border-light);
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            font-size: 12px;
            color: var(--text-muted);
            text-align: center;
        }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(8px); }
            to { opacity: 1; transform: translateY(0); }
        }

        @keyframes spin { to { transform: rotate(360deg); } }

        @keyframes shake {
            0%, 100% { transform: translateX(0); }
            20% { transform: translateX(-6px); }
            40% { transform: translateX(6px); }
            60% { transform: translateX(-4px); }
            80% { transform: translateX(4px); }
        }

        .shake { animation: shake 0.36s ease-in-out; }
    </style>
</head>
<body>
    <div class="gate-card" id="gateCard">
        <div class="brand-header">
            <img src="/app.png" alt="Kidz Brain Academy" class="brand-logo" onerror="this.style.display='none'">
            <div class="shield-pill">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                Protected Assessment Portal
            </div>
            <h1>Kidz Brain Academy</h1>
            <p>${notConfigured ? "Site protection is active, but the access password is not configured yet." : "Enter your authorized access password to unlock the assessment portal."}</p>
        </div>

        ${
          notConfigured
            ? `<div class="setup-box">
                <strong>Admin Setup Required:</strong><br>
                In your Netlify Dashboard, go to <strong>Site configuration &rarr; Environment variables</strong>, add <code>SITE_PASSWORD</code> with your chosen password, and redeploy.
              </div>`
            : `<form id="unlockForm" autocomplete="off">
                <div class="form-group">
                    <label for="passwordInput" class="form-label">Access Password</label>
                    <div class="input-shell">
                        <span class="input-icon">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                        </span>
                        <input
                            type="password"
                            id="passwordInput"
                            class="password-input"
                            placeholder="Enter access password"
                            autocomplete="current-password"
                            required
                            autofocus
                        >
                        <button type="button" class="toggle-btn" id="toggleVisibility" aria-label="Show password">
                            <svg id="eyeIcon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
                        </button>
                    </div>
                </div>

                <div class="alert-box" id="errorBox" role="alert">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                    <span id="errorText"></span>
                </div>

                <button type="submit" class="unlock-btn" id="unlockBtn">
                    <span class="spinner"></span>
                    <span id="btnText">Unlock Portal</span>
                </button>
            </form>`
        }

        <div class="gate-footer">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
            <span>Server-Verified Access &bull; Saved securely in this browser</span>
        </div>
    </div>

    ${
      notConfigured
        ? ""
        : `<script>
    (function () {
        const card = document.getElementById("gateCard");
        const form = document.getElementById("unlockForm");
        const input = document.getElementById("passwordInput");
        const toggleBtn = document.getElementById("toggleVisibility");
        const eyeIcon = document.getElementById("eyeIcon");
        const unlockBtn = document.getElementById("unlockBtn");
        const btnText = document.getElementById("btnText");
        const errorBox = document.getElementById("errorBox");
        const errorText = document.getElementById("errorText");

        function showError(msg) {
            errorText.textContent = msg;
            errorBox.classList.add("show");
            card.classList.remove("shake");
            void card.offsetWidth;
            card.classList.add("shake");
        }

        toggleBtn.addEventListener("click", function () {
            const isHidden = input.type === "password";
            input.type = isHidden ? "text" : "password";
            toggleBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
            eyeIcon.innerHTML = isHidden
                ? '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"></path><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"></path><line x1="1" y1="1" x2="23" y2="23"></line>'
                : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
        });

        form.addEventListener("submit", async function (e) {
            e.preventDefault();
            errorBox.classList.remove("show");
            unlockBtn.disabled = true;
            unlockBtn.classList.add("loading");
            btnText.textContent = "Verifying...";

            try {
                const res = await fetch("/__auth/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    credentials: "same-origin",
                    body: JSON.stringify({ password: input.value })
                });
                const data = await res.json().catch(() => ({}));
                if (res.ok && data.ok) {
                    window.location.reload();
                    return;
                }
                showError(data.error || "Incorrect password. Please try again.");
            } catch (err) {
                showError("Network error. Please check your connection and try again.");
            }

            unlockBtn.disabled = false;
            unlockBtn.classList.remove("loading");
            btnText.textContent = "Unlock Portal";
            input.value = "";
            input.focus();
        });
    })();
    </script>`
    }
</body>
</html>`;
}

export default async (request, context) => {
  const url = new URL(request.url);
  const path = url.pathname;
  const isHttps = url.protocol === "https:";

  // Allow logo and favicon so the lock screen displays cleanly
  if (PUBLIC_PATHS.has(path)) {
    return context.next();
  }

  // Logout endpoint: clears the HttpOnly session cookie and redirects to /
  if (path === "/__auth/logout") {
    return new Response(null, {
      status: 302,
      headers: {
        Location: "/",
        "Set-Cookie": buildCookieHeader("", isHttps, 0),
        "Cache-Control": "no-store",
      },
    });
  }

  const sitePassword = Netlify.env.get("SITE_PASSWORD");

  // Fail closed if SITE_PASSWORD is not configured in Netlify yet
  if (!sitePassword) {
    if (path === "/__auth/login") {
      return new Response(JSON.stringify({ ok: false, error: "Site password is not configured." }), {
        status: 503,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }
    return new Response(renderGatePage({ notConfigured: true }), {
      status: 503,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  // Login endpoint: verifies password in constant time and sets signed HttpOnly cookie
  if (path === "/__auth/login") {
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    let body = {};
    try {
      body = await request.json();
    } catch {
      body = {};
    }

    const valid = await verifyPasswordConstantTime(body.password || "", sitePassword);
    if (!valid) {
      // Brief server-side delay to slow down brute-force attempts
      await new Promise((resolve) => setTimeout(resolve, 400));
      return new Response(
        JSON.stringify({ ok: false, error: "Incorrect password. Please check and try again." }),
        {
          status: 401,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        }
      );
    }

    const token = await createSessionToken(sitePassword);
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Set-Cookie": buildCookieHeader(token, isHttps, COOKIE_MAX_AGE_SECONDS),
      },
    });
  }

  // Check signed HttpOnly session cookie on EVERY page request (index.html, level*.html, etc.)
  const token = getCookie(request, COOKIE_NAME);
  const isAuthenticated = await verifySessionToken(token, sitePassword);

  if (!isAuthenticated) {
    return new Response(renderGatePage(), {
      status: 401,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        Pragma: "no-cache",
      },
    });
  }

  // Authenticated: serve the real page with private no-store headers so CDN never caches it publicly
  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "private, no-store, no-cache, must-revalidate");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
};

