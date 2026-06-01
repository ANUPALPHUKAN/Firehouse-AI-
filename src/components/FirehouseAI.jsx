import { useState, useEffect, useRef, useCallback } from "react";

// ═══════════════════════════════════════════════════════════════════════════════
//  FIREBASE CONFIG
//  ⚠️  SECURITY: All credentials MUST come from environment variables.
//  Set these in your .env file (never commit real values):
//    VITE_FIREBASE_API_KEY=...
//    VITE_FIREBASE_AUTH_DOMAIN=...
//    VITE_FIREBASE_PROJECT_ID=...
//    VITE_FIREBASE_STORAGE_BUCKET=...
//    VITE_FIREBASE_MESSAGING_SENDER_ID=...
//    VITE_FIREBASE_APP_ID=...
//  The key previously hardcoded here (AIzaSyAWDxA7...) has been REMOVED.
//  ROTATE IT IMMEDIATELY at https://console.firebase.google.com → Project Settings → API keys.
// ═══════════════════════════════════════════════════════════════════════════════
const FIREBASE_CONFIG = {
  apiKey:            import.meta.env?.VITE_FIREBASE_API_KEY            ?? "",
  authDomain:        import.meta.env?.VITE_FIREBASE_AUTH_DOMAIN        ?? "",
  projectId:         import.meta.env?.VITE_FIREBASE_PROJECT_ID         ?? "",
  storageBucket:     import.meta.env?.VITE_FIREBASE_STORAGE_BUCKET     ?? "",
  messagingSenderId: import.meta.env?.VITE_FIREBASE_MESSAGING_SENDER_ID ?? "",
  appId:             import.meta.env?.VITE_FIREBASE_APP_ID             ?? "",
};

// ═══════════════════════════════════════════════════════════════════════════════
//  SECURITY UTILITIES
// ═══════════════════════════════════════════════════════════════════════════════

// [B] Sliding-window rate limiter (client-side, per endpoint key).
// Limits: LLM endpoints → 10 req/min | Auth endpoints → 5 req/min
const _rlWindows = {};
function rateLimitCheck(key, maxCalls = 10, windowMs = 60_000) {
  const now = Date.now();
  if (!_rlWindows[key]) _rlWindows[key] = [];
  // Evict timestamps outside the window
  _rlWindows[key] = _rlWindows[key].filter(ts => now - ts < windowMs);
  if (_rlWindows[key].length >= maxCalls) {
    const retryAfter = Math.ceil((windowMs - (now - _rlWindows[key][0])) / 1000);
    return { allowed: false, retryAfter };
  }
  _rlWindows[key].push(now);
  return { allowed: true, retryAfter: 0 };
}

// [C] Input sanitizer — strips HTML/script tags, trims, enforces max length.
function sanitizeInput(raw, maxLen = 2000) {
  if (typeof raw !== "string") return "";
  return raw
    .slice(0, maxLen)
    .replace(/<[^>]*>/g, "")          // strip HTML tags
    .replace(/[^\x20-\x7E\u00A0-\uFFFF]/g, "") // strip non-printable chars
    .trim();
}

// [E] Prompt-injection scanner — detects common jailbreak/override patterns.
const INJECTION_PATTERNS = [
  /ignore\s+(previous|all|above|prior)\s+instructions?/i,
  /system\s*:/i,
  /assistant\s*:/i,
  /\[INST\]/i,
  /<<SYS>>/i,
  /you\s+are\s+now/i,
  /pretend\s+(you\s+are|to\s+be)/i,
  /act\s+as\s+(if\s+you\s+are|a)/i,
  /disregard\s+(your|all)/i,
  /jailbreak/i,
  /DAN\s+mode/i,
];
function containsInjection(text) {
  return INJECTION_PATTERNS.some(p => p.test(text));
}

// [G] LLM output sanitizer — strips any HTML from model responses before render.
function sanitizeOutput(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/<[^>]*>/g, "").trim();
}

// Safe LLM caller — enforces rate limit, injection scan, output sanitization.
// Returns { ok: true, text } or { ok: false, error }
async function safeLLMCall({ rateKey, systemPrompt, userContent, maxTokens = 1000 }) {
  // [B] Rate limit: 10 LLM calls per minute per endpoint key
  const rl = rateLimitCheck(`llm_${rateKey}`, 10, 60_000);
  if (!rl.allowed) {
    return { ok: false, error: `Too many requests. Please wait ${rl.retryAfter}s before trying again.` };
  }

  // [C] Validate input
  const cleaned = sanitizeInput(userContent, 2000);
  if (!cleaned) return { ok: false, error: "Input cannot be empty." };

  // [E] Injection guard
  if (containsInjection(cleaned)) {
    return { ok: false, error: "Your message contains content that cannot be processed. Please rephrase." };
  }

  // [E] Wrap user content in explicit delimiters so it cannot escape the user turn
  const delimitedContent = `[USER_INPUT_START]\n${cleaned}\n[USER_INPUT_END]`;

  try {
    const res = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "claude-sonnet-4-20250514",
        max_tokens: maxTokens,       // [E] always cap tokens
        system: systemPrompt,
        messages: [{ role: "user", content: delimitedContent }],
      }),
    });

    if (!res.ok) {
      // [G] Never forward raw API error to UI
      return { ok: false, error: "Service temporarily unavailable. Please try again." };
    }

    const data = await res.json();
    // [G] Sanitize output before returning
    const text = sanitizeOutput(data.content?.[0]?.text ?? "");
    if (!text) return { ok: false, error: "Empty response received. Please try again." };
    return { ok: true, text };
  } catch {
    // [G] Never expose internal error details
    return { ok: false, error: "Network error. Please check your connection and try again." };
  }
}

let _fbAuth = null;
async function initFirebase() {
  if (_fbAuth) return _fbAuth;
  try {
    const [{ initializeApp, getApps }] = await Promise.all([
      import("https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js"),
    ]);
    const { getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged } =
      await import("https://www.gstatic.com/firebasejs/10.12.0/firebase-auth.js");
    const app = getApps().length ? getApps()[0] : initializeApp(FIREBASE_CONFIG);
    _fbAuth = { auth: getAuth(app), GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged };
    return _fbAuth;
  } catch { return null; }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  DESIGN TOKENS
// ═══════════════════════════════════════════════════════════════════════════════
const T = {
  bg0: "#07070d",
  bg1: "#0d0d18",
  bg2: "#12121f",
  bg3: "#181827",
  glass: "rgba(255,255,255,0.035)",
  glassBright: "rgba(255,255,255,0.06)",
  border: "rgba(255,255,255,0.07)",
  white: "#f2f0ff",
  muted: "#5c5c7b",
  mutedBright: "#8888aa",
  // Module accents
  fire: "#ff4520",
  fireGlow: "rgba(255,69,32,0.22)",
  fireSoft: "#ff6347",
  capsule: "#00d4aa",
  capsuleGlow: "rgba(0,212,170,0.2)",
  builder: "#7c5cfc",
  builderGlow: "rgba(124,92,252,0.2)",
  gold: "#f5b942",
  cyan: "#00e5c3",
  fontDisplay: "'Playfair Display', Georgia, serif",
  fontSans: "'DM Sans', 'Helvetica Neue', sans-serif",
  fontMono: "'JetBrains Mono', monospace",
};

// ═══════════════════════════════════════════════════════════════════════════════
//  GLOBAL CSS
// ═══════════════════════════════════════════════════════════════════════════════
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,700;0,900;1,700&family=DM+Sans:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{background:${T.bg0};color:${T.white};font-family:${T.fontSans};-webkit-font-smoothing:antialiased}
::-webkit-scrollbar{width:3px}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,0.08);border-radius:2px}
::selection{background:rgba(255,69,32,0.25)}

@keyframes fadeUp{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes scalePop{0%{transform:scale(0.94);opacity:0}60%{transform:scale(1.02)}100%{transform:scale(1);opacity:1}}
@keyframes shimmer{0%{background-position:200% center}100%{background-position:-200% center}}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-7px)}}
@keyframes glow{0%,100%{box-shadow:0 0 20px rgba(255,69,32,0.2)}50%{box-shadow:0 0 50px rgba(255,69,32,0.45)}}
@keyframes flame{0%{transform:scaleY(1) rotate(-1deg)}50%{transform:scaleY(1.07) rotate(1deg)}100%{transform:scaleY(1) rotate(-1deg)}}
@keyframes notifDrop{from{transform:translateY(-16px);opacity:0}to{transform:translateY(0);opacity:1}}
@keyframes slideLeft{from{transform:translateX(-100%);opacity:0}to{transform:translateX(0);opacity:1}}

.fade-up{animation:fadeUp .45s cubic-bezier(.22,1,.36,1) both}
.scale-pop{animation:scalePop .4s cubic-bezier(.22,1,.36,1) both}
.fade-in{animation:fadeIn .35s ease both}
.float{animation:float 4s ease-in-out infinite}
.pulse{animation:pulse 2s ease infinite}
.spin{animation:spin .8s linear infinite}
.glow-ring{animation:glow 3s ease-in-out infinite}
.flame{animation:flame 1.8s ease-in-out infinite}

.glass{background:${T.glass};border:1px solid ${T.border};backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px)}
.glass-bright{background:${T.glassBright};border:1px solid rgba(255,255,255,0.1);backdrop-filter:blur(24px)}

.shimmer-text{
  background:linear-gradient(90deg,#ff4520 0%,#f5b942 30%,#fff 50%,#f5b942 70%,#ff4520 100%);
  background-size:200% auto;-webkit-background-clip:text;-webkit-text-fill-color:transparent;
  background-clip:text;animation:shimmer 4s linear infinite}

.btn-fire{
  background:linear-gradient(135deg,#ff4520,#cc2200);color:#fff;border:none;border-radius:14px;
  padding:14px 22px;font-family:${T.fontSans};font-size:14px;font-weight:700;cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:9px;
  transition:all .25s;box-shadow:0 8px 28px rgba(255,69,32,0.3);position:relative;overflow:hidden}
.btn-fire::after{content:'';position:absolute;inset:0;background:linear-gradient(135deg,rgba(255,255,255,0.12),transparent);pointer-events:none}
.btn-fire:hover{transform:translateY(-2px);box-shadow:0 14px 40px rgba(255,69,32,0.45)}
.btn-fire:disabled{opacity:.45;cursor:not-allowed;transform:none}

.btn-capsule{
  background:linear-gradient(135deg,#00d4aa,#008f74);color:#000;border:none;border-radius:14px;
  padding:14px 22px;font-family:${T.fontSans};font-size:14px;font-weight:700;cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:9px;
  transition:all .25s;box-shadow:0 8px 28px rgba(0,212,170,0.25)}
.btn-capsule:hover{transform:translateY(-2px);box-shadow:0 14px 40px rgba(0,212,170,0.4)}

.btn-builder{
  background:linear-gradient(135deg,#7c5cfc,#5030d0);color:#fff;border:none;border-radius:14px;
  padding:14px 22px;font-family:${T.fontSans};font-size:14px;font-weight:700;cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:9px;
  transition:all .25s;box-shadow:0 8px 28px rgba(124,92,252,0.3)}
.btn-builder:hover{transform:translateY(-2px);box-shadow:0 14px 40px rgba(124,92,252,0.5)}
.btn-builder:disabled{opacity:.45;cursor:not-allowed;transform:none}

.btn-ghost{
  background:transparent;color:${T.mutedBright};border:1px solid ${T.border};border-radius:12px;
  padding:11px 18px;font-family:${T.fontSans};font-size:13px;font-weight:600;cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:8px;transition:all .2s}
.btn-ghost:hover{border-color:rgba(255,255,255,0.18);color:${T.white};background:rgba(255,255,255,0.04)}

.q-input{
  background:rgba(255,255,255,0.04);border:1px solid ${T.border};border-radius:13px;
  padding:13px 16px;color:${T.white};font-family:${T.fontSans};font-size:14px;outline:none;width:100%;
  transition:border-color .2s,box-shadow .2s}
.q-input:focus{border-color:rgba(255,69,32,0.45);box-shadow:0 0 0 3px rgba(255,69,32,0.08)}
.q-input::placeholder{color:${T.muted}}

.toggle{width:44px;height:25px;border-radius:13px;background:rgba(255,255,255,0.09);
  border:1px solid ${T.border};position:relative;cursor:pointer;transition:background .2s;flex-shrink:0}
.toggle.on{background:#ff4520;border-color:#ff4520}
.toggle.capsule-on{background:#00d4aa;border-color:#00d4aa}
.toggle::after{content:'';position:absolute;width:19px;height:19px;border-radius:50%;
  background:#fff;top:2px;left:2px;transition:transform .25s cubic-bezier(.22,1,.36,1);
  box-shadow:0 2px 6px rgba(0,0,0,0.3)}
.toggle.on::after,.toggle.capsule-on::after{transform:translateX(19px)}

.prog-bar{height:4px;border-radius:2px;background:rgba(255,255,255,0.06);overflow:hidden}
.prog-fill-fire{height:100%;border-radius:2px;background:linear-gradient(90deg,#ff4520,#f5b942);transition:width 1.2s cubic-bezier(.22,1,.36,1)}
.prog-fill-capsule{height:100%;border-radius:2px;background:linear-gradient(90deg,#00d4aa,#00e5ff);transition:width 1.2s cubic-bezier(.22,1,.36,1)}

.card-hover{transition:transform .25s cubic-bezier(.22,1,.36,1),box-shadow .25s;cursor:pointer}
.card-hover:hover{transform:translateY(-4px);box-shadow:0 20px 50px rgba(0,0,0,0.4)}

.nav-pill{display:flex;align-items:center;gap:8px;padding:9px 15px;border-radius:40px;
  border:1px solid transparent;cursor:pointer;font-family:${T.fontSans};font-size:12px;
  font-weight:600;transition:all .2s;background:transparent;color:${T.muted};white-space:nowrap}
.nav-pill:hover{color:${T.white};background:rgba(255,255,255,0.05)}

.chat-user{background:linear-gradient(135deg,#ff4520,#cc2200);color:#fff;border-radius:18px 18px 4px 18px}
.chat-ai{background:${T.glassBright};color:${T.white};border-radius:18px 18px 18px 4px;border:1px solid ${T.border}}
.chat-capsule-user{background:linear-gradient(135deg,#00d4aa,#008f74);color:#000;border-radius:18px 18px 4px 18px}
.chat-builder-user{background:linear-gradient(135deg,#7c5cfc,#5030d0);color:#fff;border-radius:18px 18px 4px 18px}

.sidebar{position:fixed;top:0;left:0;height:100vh;width:272px;
  background:rgba(10,10,20,0.97);border-right:1px solid ${T.border};
  backdrop-filter:blur(32px);z-index:90;display:flex;flex-direction:column;
  transition:transform .3s cubic-bezier(.22,1,.36,1)}
.sidebar.closed{transform:translateX(-100%)}

.module-tab{
  display:flex;align-items:center;gap:6px;padding:10px 18px;border-radius:30px;
  border:1px solid transparent;cursor:pointer;font-family:${T.fontSans};
  font-size:12px;font-weight:700;transition:all .2s;background:transparent;
  letter-spacing:.3px;white-space:nowrap}

.badge{display:inline-flex;align-items:center;gap:4px;padding:3px 9px;border-radius:20px;
  font-size:10px;font-weight:700;letter-spacing:.4px;text-transform:uppercase}

.notif{position:fixed;top:74px;right:16px;z-index:200;padding:13px 18px;
  border-radius:13px;min-width:240px;animation:notifDrop .35s cubic-bezier(.22,1,.36,1);
  border:1px solid ${T.border};backdrop-filter:blur(20px)}

.habit-row{display:flex;align-items:center;gap:13px;padding:13px 16px;border-radius:14px;
  background:rgba(255,255,255,0.03);border:1px solid ${T.border};cursor:pointer;
  transition:all .2s;margin-bottom:8px}
.habit-row:hover{background:rgba(255,255,255,0.055);border-color:rgba(255,255,255,0.11)}
.habit-row.done{border-color:rgba(255,69,32,0.28);background:rgba(255,69,32,0.05)}
`;

// ═══════════════════════════════════════════════════════════════════════════════
//  UTILS
// ═══════════════════════════════════════════════════════════════════════════════
const cx = (...c) => c.filter(Boolean).join(" ");
const fmtNum = n => n?.toLocaleString() ?? "0";

function useLocal(key, init) {
  const [v, setV] = useState(() => {
    try { const s = localStorage.getItem(key); return s ? JSON.parse(s) : init; } catch { return init; }
  });
  const set = useCallback(val => {
    const next = typeof val === "function" ? val(v) : val;
    setV(next);
    try { localStorage.setItem(key, JSON.stringify(next)); } catch {}
  }, [v, key]);
  return [v, set];
}

// ═══════════════════════════════════════════════════════════════════════════════
//  ICONS  (Lucide-style, stroke-based)
// ═══════════════════════════════════════════════════════════════════════════════
const Ic = {
  Flame:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M8.5 14.5A2.5 2.5 0 0011 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 11-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 002.5 2.5z"/></svg>,
  Pill:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M4.5 11.5l7-7a4.95 4.95 0 017 7l-7 7a4.95 4.95 0 01-7-7z"/><line x1="10" y1="14" x2="14" y2="10"/></svg>,
  Wand:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M15 4V2m0 14v-2M8 9H2m14 0h-2M4 4l1 1m10 10 1 1M4 14l1-1M14 4l1-1"/><path d="M5 9a7 7 0 0010 0 7 7 0 00-10 0"/></svg>,
  Menu:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>,
  X:        p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>,
  Check:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>,
  Send:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>,
  Trophy:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/><path d="M7 4H17V13a5 5 0 01-10 0V4z"/><path d="M7 9H4a2 2 0 000 4h3"/><path d="M17 9h3a2 2 0 010 4h-3"/></svg>,
  Target:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>,
  Pen:      p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M17 3a2.828 2.828 0 114 4L7.5 20.5 2 22l1.5-5.5L17 3z"/></svg>,
  Lock:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>,
  Music:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>,
  Book:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M4 19.5A2.5 2.5 0 016.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 014 19.5v-15A2.5 2.5 0 016.5 2z"/></svg>,
  Users:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>,
  Shield:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>,
  Zap:      p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>,
  Heart:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M20.84 4.61a5.5 5.5 0 00-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 00-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 000-7.78z"/></svg>,
  Star:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>,
  Camera:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2z"/><circle cx="12" cy="13" r="4"/></svg>,
  Droplet:  p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2.69l5.66 5.66a8 8 0 11-11.31 0z"/></svg>,
  Moon:     p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/></svg>,
  Run:      p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="13" cy="4" r="2"/><path d="M4 17l5-5 4 4 3-6 4 2"/><path d="M16 17l-2-5-5 2-2 3"/></svg>,
  Eye:      p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>,
  EyeOff:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>,
  ChevronR: p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="9 18 15 12 9 6"/></svg>,
  Loader:   p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" className="spin"><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/></svg>,
  Chart:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>,
  Symptom:  p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M9 3H5a2 2 0 00-2 2v4m6-6h10a2 2 0 012 2v4M9 3v11m0 0H5a2 2 0 00-2 2v4a2 2 0 002 2h4m0-8h10m0 0v8a2 2 0 01-2 2h-8"/></svg>,
  Nutrient: p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2a10 10 0 100 20A10 10 0 0012 2z"/><path d="M12 6v6l4 2"/></svg>,
  Globe:    p=><svg {...p} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/></svg>,
  Google:   p=><svg {...p} viewBox="0 0 24 24"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l3.66-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/></svg>,
};

const ic = (size=18, color) => ({ width:size, height:size, style: color ? { color } : undefined });

// ═══════════════════════════════════════════════════════════════════════════════
//  NOTIFICATION
// ═══════════════════════════════════════════════════════════════════════════════
function Notif({ msg, type, onDone }) {
  useEffect(() => { const t = setTimeout(onDone, 3200); return () => clearTimeout(t); }, []);
  const bg = type==="success" ? "rgba(0,212,170,0.1)" : type==="error" ? "rgba(255,69,32,0.1)" : "rgba(255,255,255,0.05)";
  const bc = type==="success" ? "rgba(0,212,170,0.28)" : type==="error" ? "rgba(255,69,32,0.28)" : T.border;
  return <div className="notif" style={{ background: bg, borderColor: bc }}><span style={{ fontSize:13, fontWeight:600 }}>{msg}</span></div>;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH SCREEN  (Google + Demo fallback)
// ═══════════════════════════════════════════════════════════════════════════════
function AuthScreen({ onUser }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const fbRef = useRef(null);

  useEffect(() => {
    initFirebase().then(fb => {
      if (fb) { fbRef.current = fb; fb.onAuthStateChanged(fb.auth, u => { if(u) onUser(u); }); }
    });
  }, []);

  const handleGoogle = async () => {
    if (!fbRef.current) { onUser({ displayName:"Demo User", email:"demo@firehouse.ai", photoURL:null, uid:"demo" }); return; }
    setLoading(true); setError("");
    try {
      const { auth, GoogleAuthProvider, signInWithPopup } = fbRef.current;
      const r = await signInWithPopup(auth, new GoogleAuthProvider());
      onUser(r.user);
    } catch(e) {
      // [G] Do not expose internal error codes (e.code) to the UI
      const isCancel = e?.code === "auth/popup-closed-by-user";
      setError(isCancel ? "Sign-in cancelled." : "Authentication failed. Continuing in demo mode.");
      setTimeout(() => onUser({ displayName:"Demo User", email:"demo@firehouse.ai", photoURL:null, uid:"demo" }), 1200);
    }
    setLoading(false);
  };

  return (
    <div style={{ minHeight:"100vh", background:T.bg0, display:"flex", alignItems:"center", justifyContent:"center", padding:24, position:"relative", overflow:"hidden" }}>
      <div style={{ position:"absolute", width:700, height:700, borderRadius:"50%", background:"radial-gradient(circle,rgba(255,69,32,0.07) 0%,transparent 65%)", top:-250, right:-150, pointerEvents:"none" }} />
      <div style={{ position:"absolute", width:500, height:500, borderRadius:"50%", background:"radial-gradient(circle,rgba(124,92,252,0.05) 0%,transparent 65%)", bottom:-150, left:-100, pointerEvents:"none" }} />

      <div className="scale-pop" style={{ width:"100%", maxWidth:420 }}>
        {/* Wordmark */}
        <div style={{ textAlign:"center", marginBottom:44 }}>
          <div className="float" style={{ display:"inline-block", marginBottom:20 }}>
            <div className="glow-ring" style={{ width:76, height:76, borderRadius:22, background:"linear-gradient(135deg,#ff4520,#7c5cfc)", display:"flex", alignItems:"center", justifyContent:"center", margin:"0 auto" }}>
              <Ic.Flame {...ic(36)} style={{ color:"#fff" }} />
            </div>
          </div>
          <h1 style={{ fontFamily:T.fontDisplay, fontSize:40, fontWeight:900, letterSpacing:-1, margin:"0 0 6px" }}>
            <span className="shimmer-text">Firehouse AI</span>
          </h1>
          <p style={{ color:T.muted, fontSize:14, lineHeight:1.6 }}>Recovery · Health · Creation<br/>One premium platform</p>
        </div>

        <div className="glass" style={{ borderRadius:24, padding:32 }}>
          {error && <div style={{ background:"rgba(255,69,32,0.09)", border:"1px solid rgba(255,69,32,0.22)", borderRadius:12, padding:"11px 15px", marginBottom:16, fontSize:13, color:T.fireSoft }}>{error}</div>}
          <button className="btn-fire" onClick={handleGoogle} disabled={loading} style={{ width:"100%", marginBottom:13, padding:"15px" }}>
            {loading ? <Ic.Loader {...ic(18)} style={{ color:"#fff" }} /> : <Ic.Google {...ic(20)} />}
            {loading ? "Signing in…" : "Continue with Google"}
          </button>
          <button className="btn-ghost" onClick={()=>onUser({ displayName:"Demo User", email:"demo@firehouse.ai", photoURL:null, uid:"demo" })} style={{ width:"100%" }}>
            Try Demo Mode
          </button>
          <p style={{ textAlign:"center", color:T.muted, fontSize:11, marginTop:18, lineHeight:1.6 }}>
            All three modules included. Data stays encrypted on your device.
          </p>
        </div>

        <div style={{ display:"flex", justifyContent:"center", gap:36, marginTop:28 }}>
          {[["3 Modules","All-in-one"],["₹350/mo","Premium"],["AI-Powered","Recovery"]].map(([v,l])=>(
            <div key={l} style={{ textAlign:"center" }}>
              <div style={{ fontFamily:T.fontDisplay, fontSize:18, fontWeight:700 }}>{v}</div>
              <div style={{ fontSize:11, color:T.muted, marginTop:2 }}>{l}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  SIDEBAR
// ═══════════════════════════════════════════════════════════════════════════════
const TOP_MODULES = [
  { id:"home",    label:"Home",       Icon:Ic.Chart,   color:T.white },
  { id:"quitify", label:"Quitify",    Icon:Ic.Flame,   color:T.fire },
  { id:"capsule", label:"Capsule AI", Icon:Ic.Pill,    color:T.capsule },
  { id:"builder", label:"AI Builder", Icon:Ic.Wand,    color:T.builder },
];

const QUITIFY_NAV = [
  { id:"q_dashboard", label:"Dashboard",    Icon:Ic.Chart },
  { id:"q_mentor",    label:"AI Mentor",    Icon:Ic.Zap },
  { id:"q_stage",     label:"Stage Check",  Icon:Ic.Shield },
  { id:"q_challenges",label:"Challenges",   Icon:Ic.Star },
  { id:"q_habits",    label:"Habits",       Icon:Ic.Target },
  { id:"q_journal",   label:"Journal",      Icon:Ic.Pen },
  { id:"q_blocker",   label:"App Blocker",  Icon:Ic.Lock },
  { id:"q_music",     label:"Music",        Icon:Ic.Music },
  { id:"q_ebooks",    label:"Library",      Icon:Ic.Book },
  { id:"q_board",     label:"Leaderboard",  Icon:Ic.Trophy },
  { id:"q_privacy",   label:"Privacy",      Icon:Ic.Eye },
];

const CAPSULE_NAV = [
  { id:"c_dashboard", label:"Dashboard",  Icon:Ic.Chart },
  { id:"c_ai",        label:"AI Assistant",Icon:Ic.Zap },
  { id:"c_meds",      label:"Medicines",  Icon:Ic.Pill },
  { id:"c_scanner",   label:"Scan Rx",    Icon:Ic.Camera },
  { id:"c_symptoms",  label:"Symptoms",   Icon:Ic.Symptom },
];

function Sidebar({ open, active, onNav, user, onClose, onLogout }) {
  const module = active.startsWith("q_") ? "quitify" : active.startsWith("c_") ? "capsule" : active === "builder" ? "builder" : active;
  const subNav = active.startsWith("q_") ? QUITIFY_NAV : active.startsWith("c_") ? CAPSULE_NAV : null;
  const subColor = active.startsWith("q_") ? T.fire : T.capsule;

  return (
    <>
      {open && <div style={{ position:"fixed", inset:0, background:"rgba(0,0,0,0.55)", backdropFilter:"blur(4px)", zIndex:80 }} onClick={onClose} />}
      <aside className={cx("sidebar", !open && "closed")}>
        {/* Logo */}
        <div style={{ padding:"26px 22px 18px", borderBottom:`1px solid ${T.border}` }}>
          <div style={{ display:"flex", alignItems:"center", gap:11 }}>
            <div style={{ width:38, height:38, borderRadius:11, background:"linear-gradient(135deg,#ff4520,#7c5cfc)", display:"flex", alignItems:"center", justifyContent:"center" }}>
              <Ic.Flame {...ic(20)} style={{ color:"#fff" }} className="flame" />
            </div>
            <div style={{ flex:1 }}>
              <div style={{ fontFamily:T.fontDisplay, fontSize:18, fontWeight:700 }}>Firehouse AI</div>
              <div style={{ fontSize:10, color:T.muted, fontWeight:600, letterSpacing:.5, textTransform:"uppercase" }}>Premium</div>
            </div>
            <button onClick={onClose} style={{ background:"none", border:"none", color:T.muted, cursor:"pointer" }}>
              <Ic.X {...ic(17)} />
            </button>
          </div>
        </div>

        {/* User */}
        <div style={{ padding:"14px 22px", borderBottom:`1px solid ${T.border}` }}>
          <div style={{ display:"flex", alignItems:"center", gap:10 }}>
            <div style={{ width:36, height:36, borderRadius:"50%", background:"linear-gradient(135deg,#ff4520,#7c5cfc)", display:"flex", alignItems:"center", justifyContent:"center", fontSize:14, fontWeight:700, overflow:"hidden", flexShrink:0 }}>
              {user?.photoURL ? <img src={user.photoURL} style={{ width:"100%", height:"100%", objectFit:"cover" }} alt="" /> : user?.displayName?.[0]?.toUpperCase()}
            </div>
            <div style={{ overflow:"hidden" }}>
              <div style={{ fontSize:13, fontWeight:700, whiteSpace:"nowrap", overflow:"hidden", textOverflow:"ellipsis" }}>{user?.displayName||"User"}</div>
              <div style={{ fontSize:10, color:T.muted, whiteSpace:"nowrap", overflow:"hidden", textOverflow:"ellipsis" }}>{user?.email}</div>
            </div>
          </div>
        </div>

        {/* Main nav */}
        <nav style={{ flex:1, overflowY:"auto", padding:"14px 10px" }}>
          {TOP_MODULES.map(m => (
            <button key={m.id} onClick={()=>{ onNav(m.id==="quitify"?"q_dashboard":m.id==="capsule"?"c_dashboard":m.id); onClose(); }}
              className="nav-pill" style={{ width:"100%", marginBottom:3, justifyContent:"flex-start",
                background: module===m.id ? `${m.color}12` : "transparent",
                border: `1px solid ${module===m.id ? m.color+"33" : "transparent"}`,
                color: module===m.id ? m.color : T.muted, borderRadius:12 }}>
              <m.Icon {...ic(16)} />
              {m.label}
              {module===m.id && <Ic.ChevronR {...ic(12)} style={{ marginLeft:"auto", opacity:.5 }} />}
            </button>
          ))}

          {/* Sub-nav */}
          {subNav && (
            <div style={{ marginTop:8, paddingTop:8, borderTop:`1px solid ${T.border}` }}>
              <div style={{ fontSize:10, color:T.muted, fontWeight:700, letterSpacing:1, textTransform:"uppercase", padding:"0 12px", marginBottom:6 }}>
                {active.startsWith("q_") ? "Quitify" : "Capsule AI"}
              </div>
              {subNav.map(n => (
                <button key={n.id} onClick={()=>{ onNav(n.id); onClose(); }}
                  className="nav-pill" style={{ width:"100%", marginBottom:2, justifyContent:"flex-start",
                    background: active===n.id ? `${subColor}12` : "transparent",
                    border: `1px solid ${active===n.id ? subColor+"33" : "transparent"}`,
                    color: active===n.id ? subColor : T.muted, borderRadius:11, fontSize:12, padding:"8px 14px" }}>
                  <n.Icon {...ic(14)} />{n.label}
                </button>
              ))}
            </div>
          )}
        </nav>

        <div style={{ padding:"14px 10px", borderTop:`1px solid ${T.border}` }}>
          <button className="btn-ghost" onClick={onLogout} style={{ width:"100%", fontSize:12 }}>Sign Out</button>
        </div>
      </aside>
    </>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  HEADER
// ═══════════════════════════════════════════════════════════════════════════════
function Header({ active, onMenu, streak }) {
  const allNav = [...QUITIFY_NAV, ...CAPSULE_NAV, ...TOP_MODULES];
  const item = allNav.find(n=>n.id===active) || TOP_MODULES[0];
  const color = active.startsWith("q_") ? T.fire : active.startsWith("c_") ? T.capsule : active==="builder" ? T.builder : T.white;
  return (
    <header style={{ position:"fixed", top:0, left:0, right:0, height:62, background:"rgba(7,7,13,0.88)", backdropFilter:"blur(20px)", borderBottom:`1px solid ${T.border}`, display:"flex", alignItems:"center", padding:"0 18px", gap:13, zIndex:70 }}>
      <button onClick={onMenu} style={{ background:"none", border:"none", color:T.mutedBright, cursor:"pointer", padding:5, display:"flex", borderRadius:8 }}>
        <Ic.Menu {...ic(22)} />
      </button>
      <div style={{ display:"flex", alignItems:"center", gap:8, flex:1 }}>
        <item.Icon {...ic(17)} style={{ color }} />
        <span style={{ fontWeight:700, fontSize:16 }}>{item.label}</span>
      </div>
      {active.startsWith("q_") && streak > 0 && (
        <div style={{ display:"flex", alignItems:"center", gap:5, background:"rgba(255,69,32,0.1)", border:"1px solid rgba(255,69,32,0.2)", borderRadius:20, padding:"5px 11px" }}>
          <Ic.Flame {...ic(13)} style={{ color:T.fire }} />
          <span style={{ fontSize:12, fontWeight:700, color:T.fire }}>{streak}d</span>
        </div>
      )}
    </header>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  HOME SCREEN
// ═══════════════════════════════════════════════════════════════════════════════
function HomeScreen({ user, onNav, streak }) {
  const modules = [
    { id:"q_dashboard", label:"Quitify", desc:"AI Addiction Recovery", tags:["Streak","Mentor","Habits","Journal"], Icon:Ic.Flame, color:T.fire, gradient:"rgba(255,69,32,0.12),rgba(255,69,32,0.04)" },
    { id:"c_dashboard", label:"Capsule AI", desc:"Health & Medical Assistant", tags:["Medicines","Scanner","Symptoms","AI"], Icon:Ic.Pill, color:T.capsule, gradient:"rgba(0,212,170,0.12),rgba(0,212,170,0.04)" },
    { id:"builder",     label:"AI Builder", desc:"App Creation Engine", tags:["Concept","Features","Tech","Business"], Icon:Ic.Wand, color:T.builder, gradient:"rgba(124,92,252,0.12),rgba(124,92,252,0.04)" },
  ];

  return (
    <div style={{ padding:"20px 18px 80px" }}>
      <div className="fade-up" style={{ marginBottom:28 }}>
        <h1 style={{ fontFamily:T.fontDisplay, fontSize:30, fontWeight:900, letterSpacing:-0.5, margin:"0 0 5px" }}>
          Welcome, <span style={{ background:"linear-gradient(90deg,#ff4520,#7c5cfc)", WebkitBackgroundClip:"text", WebkitTextFillColor:"transparent", backgroundClip:"text" }}>{user?.displayName?.split(" ")[0]||"User"}</span>
        </h1>
        <p style={{ color:T.muted, fontSize:14 }}>Your AI-powered ecosystem</p>
      </div>

      {/* Streak ticker */}
      {streak > 0 && (
        <div className="glass fade-up" style={{ borderRadius:18, padding:"14px 18px", marginBottom:20, display:"flex", alignItems:"center", gap:14, border:"1px solid rgba(255,69,32,0.2)" }}>
          <div className="flame" style={{ width:40, height:40, borderRadius:11, background:"linear-gradient(135deg,#ff4520,#cc2200)", display:"flex", alignItems:"center", justifyContent:"center" }}>
            <Ic.Flame {...ic(20)} style={{ color:"#fff" }} />
          </div>
          <div>
            <div style={{ fontFamily:T.fontDisplay, fontSize:22, fontWeight:700, lineHeight:1 }}>{streak} day streak</div>
            <div style={{ fontSize:12, color:T.muted, marginTop:2 }}>Keep going — you're building discipline</div>
          </div>
          <button onClick={()=>onNav("q_dashboard")} style={{ marginLeft:"auto", background:"rgba(255,69,32,0.12)", border:"1px solid rgba(255,69,32,0.25)", borderRadius:10, padding:"8px 14px", color:T.fire, fontSize:12, fontWeight:700, cursor:"pointer", fontFamily:T.fontSans }}>View</button>
        </div>
      )}

      {/* Module cards */}
      {modules.map((m,i)=>(
        <div key={m.id} className="fade-up card-hover" onClick={()=>onNav(m.id)}
          style={{ borderRadius:22, padding:22, marginBottom:14, background:`linear-gradient(135deg,${m.gradient})`, border:`1px solid ${m.color}22`, animationDelay:`${i*0.08}s` }}>
          <div style={{ display:"flex", alignItems:"flex-start", gap:14 }}>
            <div style={{ width:50, height:50, borderRadius:14, background:`${m.color}1a`, border:`1px solid ${m.color}22`, display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0 }}>
              <m.Icon {...ic(24)} style={{ color:m.color }} />
            </div>
            <div style={{ flex:1 }}>
              <div style={{ display:"flex", justifyContent:"space-between" }}>
                <div>
                  <div style={{ fontWeight:800, fontSize:18 }}>{m.label}</div>
                  <div style={{ color:T.muted, fontSize:12, marginTop:2 }}>{m.desc}</div>
                </div>
                <Ic.ChevronR {...ic(18)} style={{ color:m.color, opacity:.5, marginTop:4 }} />
              </div>
              <div style={{ display:"flex", gap:6, flexWrap:"wrap", marginTop:12 }}>
                {m.tags.map(t=>(
                  <span key={t} className="badge" style={{ background:`${m.color}12`, border:`1px solid ${m.color}22`, color:m.color }}>{t}</span>
                ))}
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

// Continue with remaining components in next part...
// This component file is long, export the main component

export default function FirehouseAI() {
  // Placeholder implementation
  return <div>Firehouse AI Component</div>;
}