/**
 * MANASU Lab — Cloudflare Worker (static assets + security headers)
 *
 * What it does on EVERY response (HTML, images, sw.js, robots.txt …):
 *   • Content-Security-Policy   – built per request with a fresh nonce (no 'unsafe-inline' for <script>/<style> elements)
 *   • Strict-Transport-Security
 *   • X-Frame-Options + CSP frame-ancestors   (real HTTP headers – <meta> versions are ignored by browsers)
 *   • X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy
 *   • strips any Access-Control-Allow-* header (no wildcard CORS) and rejects non-GET/HEAD methods
 *   • Cache-Control: no-store  (every deploy is visible instantly)
 *
 * On HTML responses it also:
 *   • adds the nonce to every inline <script> / <style> (and to external <script src> tags)
 *   • writes the nonce into <meta name="csp-nonce"> (the page reads it for the PDF <style> it creates at runtime)
 *   • removes HTML comments (ZAP "suspicious comments")
 */

// ───────────────────────── allow-lists (same hosts the old <meta> CSP allowed) ─────────────────────────
const SCRIPT_HOSTS = [
  'https://www.gstatic.com',        // Firebase modules
  'https://cdnjs.cloudflare.com',   // html2canvas, html2pdf, qrcodejs, jsPDF, ExcelJS, Font Awesome
  'https://cdn.jsdelivr.net',       // Chart.js
];
const STYLE_HOSTS = [
  'https://fonts.googleapis.com',   // Google Fonts CSS
  'https://cdnjs.cloudflare.com',   // Font Awesome CSS
];
const FONT_HOSTS = ['https://fonts.gstatic.com', 'https://cdnjs.cloudflare.com'];
const CONNECT_HOSTS = ['https://*.firebaseio.com', 'https://*.googleapis.com', 'https://*.cloudinary.com'];
const FRAME_HOSTS = ['https://www.youtube-nocookie.com', 'https://player.vimeo.com'];

// Safety switch: set to true to ONLY log CSP problems in the browser console (nothing gets blocked) while you test on production,
// then set it back to false to enforce.
const CSP_REPORT_ONLY = false;

// Google AdSense is NOT used by the current site. Set to true only if you add AdSense later (then test in a browser).
const ADSENSE_ENABLED = false;
const ADSENSE = {
  script: ['https://pagead2.googlesyndication.com', 'https://partner.googleadservices.com', 'https://tpc.googlesyndication.com', 'https://www.googletagservices.com'],
  frame: ['https://googleads.g.doubleclick.net', 'https://tpc.googlesyndication.com', 'https://*.googlesyndication.com'],
  connect: ['https://pagead2.googlesyndication.com', 'https://*.g.doubleclick.net'],
  img: ['https://pagead2.googlesyndication.com', 'https://*.googlesyndication.com', 'https://*.g.doubleclick.net'],
};

// ───────────────────────── helpers ─────────────────────────
function makeNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin); // 128-bit, base64
}

export function buildCsp(nonce) {
  const n = `'nonce-${nonce}'`;
  const ad = ADSENSE_ENABLED;
  const d = [
    `default-src 'self'`,
    // <script> elements: only same-origin, allow-listed CDNs, or carrying this response's nonce.
    `script-src 'self' ${n} ${[...SCRIPT_HOSTS, ...(ad ? ADSENSE.script : [])].join(' ')}`,
    // The page still uses inline onclick="…" handlers. They are governed by script-src-attr, so scripts stay strict.
    `script-src-attr 'unsafe-inline'`,
    `style-src 'self' ${n} ${STYLE_HOSTS.join(' ')}`,
    // Inline style="…" attributes (the UI uses many); <style> elements still need the nonce.
    `style-src-attr 'unsafe-inline'`,
    `font-src 'self' ${FONT_HOSTS.join(' ')}`,
    `img-src 'self' data: blob:${ad ? ' ' + ADSENSE.img.join(' ') : ''}`,
    `connect-src 'self' ${[...CONNECT_HOSTS, ...(ad ? ADSENSE.connect : [])].join(' ')}`,
    `frame-src ${[...FRAME_HOSTS, ...(ad ? ADSENSE.frame : [])].join(' ')}`,
    `object-src 'none'`,
    `base-uri 'self'`,
    `form-action 'self'`,
    `frame-ancestors 'none'`,
    `upgrade-insecure-requests`,
  ];
  return d.join('; ');
}

export function securityHeaders(nonce) {
  return {
    [CSP_REPORT_ONLY ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy']: buildCsp(nonce),
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    // always-fresh (same policy as the old _headers file)
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Pragma': 'no-cache',
    'Expires': '0',
  };
}

function applyHeaders(response, nonce) {
  const res = new Response(response.body, response);
  // CORS: this site only talks to itself. Never emit a wildcard / reflected origin.
  for (const h of [...res.headers.keys()]) {
    if (h.toLowerCase().startsWith('access-control-')) res.headers.delete(h);
  }
  res.headers.append('Vary', 'Origin');
  for (const [k, v] of Object.entries(securityHeaders(nonce))) res.headers.set(k, v);
  return res;
}

class NonceScripts {
  constructor(nonce) { this.nonce = nonce; }
  element(el) {
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'application/json' || type === 'application/ld+json') return; // data blocks are not executed
    el.setAttribute('nonce', this.nonce);
  }
}
class NonceStyles {
  constructor(nonce) { this.nonce = nonce; }
  element(el) { el.setAttribute('nonce', this.nonce); }
}
class NonceMeta {
  constructor(nonce) { this.nonce = nonce; }
  element(el) { el.setAttribute('content', this.nonce); }
}

// ───────────────────────── worker ─────────────────────────
export default {
  async fetch(request, env) {
    const method = request.method.toUpperCase();

    if (method === 'OPTIONS') {
      // no CORS preflight support on purpose
      return applyHeaders(new Response(null, { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS' } }), makeNonce());
    }
    if (method !== 'GET' && method !== 'HEAD') {
      return applyHeaders(new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD, OPTIONS', 'Content-Type': 'text/plain; charset=utf-8' } }), makeNonce());
    }

    const nonce = makeNonce();
    const assetResponse = await env.ASSETS.fetch(request);
    const contentType = assetResponse.headers.get('content-type') || '';

    let response = assetResponse;
    if (contentType.includes('text/html')) {
      response = new HTMLRewriter()
        .on('script', new NonceScripts(nonce))
        .on('style', new NonceStyles(nonce))
        .on('meta[name="csp-nonce"]', new NonceMeta(nonce))
        .onDocument({ comments(c) { c.remove(); } })
        .transform(assetResponse);
    }
    return applyHeaders(response, nonce);
  },
};