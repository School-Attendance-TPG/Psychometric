#!/usr/bin/env node
/**
 * add-sri.mjs — adds  integrity="sha384-…"  to every external CDN <script>/<link> in index.html
 * and fills the <script type="application/json" id="sri-map"> block for scripts loaded on demand
 * (jsPDF, jsPDF-AutoTable, ExcelJS …).
 *
 * The hashes are computed from the real files, so they are always correct.
 *   usage:  node scripts/add-sri.mjs ./public/index.html
 * Run it again whenever you change a CDN version. Needs Node 18+ (no packages).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const file = process.argv[2] || './public/index.html';
let html = readFileSync(file, 'utf8');

const sha384 = async (url) => {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${url}`);
  return 'sha384-' + createHash('sha384').update(Buffer.from(await res.arrayBuffer())).digest('base64');
};
const cdn = /^https:\/\/(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net)\//;
const cache = new Map();
const hashOf = async (url) => { if (!cache.has(url)) cache.set(url, await sha384(url)); return cache.get(url); };

// 1) static tags
const tagRe = /<(script|link)\b[^>]*>/g;
const tags = [...html.matchAll(tagRe)].map(m => m[0]).filter(t => {
  const u = /\b(?:src|href)="([^"]+)"/.exec(t)?.[1];
  return u && cdn.test(u) && (t.startsWith('<script') || /rel="stylesheet"/.test(t));
});
for (const tag of new Set(tags)) {
  const url = /\b(?:src|href)="([^"]+)"/.exec(tag)[1];
  if (/\/npm\/[^@/]+\/|\/npm\/[^@/]+$/.test(url) && !/@\d/.test(url)) throw new Error('Pin a version first (no @latest): ' + url);
  const integrity = await hashOf(url);
  let t = tag.replace(/\sintegrity="[^"]*"/, '');
  t = t.replace(/\scrossorigin(="[^"]*")?/, '').replace(/\sreferrerpolicy="[^"]*"/, '');
  t = t.replace(/\s*(\/?)>$/, ` integrity="${integrity}" crossorigin="anonymous" referrerpolicy="no-referrer"$1>`);
  html = html.split(tag).join(t);
  console.log('✔', integrity.slice(0, 22) + '…', url);
}

// 2) scripts loaded on demand from JS:  _loadScriptOnce('https://…')
const map = {};
for (const m of html.matchAll(/_loadScriptOnce\('((?:https:\/\/(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net))[^']+)'/g)) {
  map[m[1]] = await hashOf(m[1]);
  console.log('✔', map[m[1]].slice(0, 22) + '…', m[1], '(on-demand)');
}
html = html.replace(/(<script type="application\/json" id="sri-map">)[\s\S]*?(<\/script>)/, `$1${JSON.stringify(map)}$2`);

writeFileSync(file, html);
console.log('\nDone → ' + file);