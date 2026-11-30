// ─────────────────────────────────────────────────────────────
//  נוכחות מכינה · server logic (Netlify Functions + Blobs)
// ─────────────────────────────────────────────────────────────
import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { parseICS, expand, localDate, localHM, localWeekday, DEFAULT_TZ } from './ical.mjs';

export const VERSION = '2.4.0';
// יומן המכינה – קבוע באפליקציה
export const ICAL_URL = 'https://calendar.google.com/calendar/ical/713d99d4679457d06e2857710ef7f613fff7115c84498e13d3c2ccd6da11d50c%40group.calendar.google.com/public/basic.ics';
const TZ = DEFAULT_TZ;
const DAY = 86400000;
const TICK_V = 3;

export const DEF_TEMPLATE = 'בעוד {דקות} דקות: *{משבצת}* ({שעה}){מיקום}';
export const DEF_SKIP = 'ארוחת, ארוחה, סעודה, הפסקה, הפסקת, breakfast, lunch, dinner, break';
const DEF_SETTINGS = {
  icalUrl: ICAL_URL, calName: '',
  gaUrl: 'https://api.green-api.com', gaId: '', gaToken: '', groupId: '', groupName: '',
  alertsOn: true, alertMin: 5, alertTemplate: DEF_TEMPLATE, skipWords: DEF_SKIP, signature: '',
};
const SEED = [
  ['הרטוב', 'בנימין', 'm'], ['מור יוסף', 'אביה', 'f'], ['שרגאי', 'כרמל', 'f'], ['סויסה', 'נועם', 'f'], ['לרמן', 'נטע טליה', 'f'],
  ['אלנברג', 'מעיין', 'm'], ['גורן', 'יהלי', 'f'], ['זיו', 'רום', 'm'], ['לוי', 'רוני', 'f'], ['קוסטנוביץ', 'דב', 'm'],
  ['זך', 'נופר', 'f'], ['בן שושן', 'נהורה', 'f'], ['סיבוני', 'אליה', 'f'], ['הייני', 'עדן', 'f'], ['בן עטר', 'עמית', 'f'],
  ['לנקסנר', 'טליה רחל', 'f'], ['נידם', 'יהלי', 'f'], ['המר', 'ליאור', 'f'], ['מינץ', 'נועה', 'f'], ['כהן', 'עמית', 'm'],
  ['פרס', 'יערי', 'm'], ['אביב', 'אלי', 'm'], ['יעקובי', 'יאיר', 'm'], ['ברד"ח גולדשטיין', 'עמיתאי', 'm'], ['מן', 'עידו', 'm'],
  ['בנסון', 'איתן', 'm'], ['נוריאל', 'אלה', 'f'], ['כוחן', 'אוהד', 'm'], ['ליאני', 'אביגיל', 'f'], ['דיין', 'רועי', 'm'],
  ['צור', 'רותם', 'm'], ['שפירא', 'אליה', 'f'], ['דגן', 'תמר', 'f'], ['מוקד', 'אייל', 'm'], ['כהן', 'איילת', 'f'],
  ['ארגוב', 'שירה', 'f'], ['גולדברג', 'עדינה', 'f'],
];

/* ═══════════ storage ═══════════ */
let STORE = null;
export function store() { return STORE || (STORE = getStore({ name: 'nochechut', consistency: 'strong' })); }
export function _setStore(s) { STORE = s; AUTH = null; CAL = null; }
async function getJ(key, def = null) {
  const v = await store().get(key, { type: 'json' });
  return v == null ? def : v;
}
const setJ = (key, val) => store().setJSON(key, val);
async function updateJ(key, fn, def) {
  for (let i = 0; i < 4; i++) {
    let cur = null, etag = null;
    if (typeof store().getWithMetadata === 'function') {
      const r = await store().getWithMetadata(key, { type: 'json' });
      if (r) { cur = r.data; etag = r.etag; }
    } else cur = await store().get(key, { type: 'json' });
    const next = fn(cur == null ? structuredClone(def) : cur);
    const opts = etag ? { onlyIfMatch: etag } : cur == null ? { onlyIfNew: true } : undefined;
    const res = await store().setJSON(key, next, opts);
    if (!res || res.modified !== false) return next;
  }
  throw httpErr('busy', 'השמירה נכשלה בגלל עדכון במקביל – נסה שוב');
}
function httpErr(code, message) { const e = new Error(message); e.code = code; return e; }

/* ═══════════ auth ═══════════ */
let AUTH = null; // { data, at }
async function getAuth(force) {
  if (!force && AUTH && Date.now() - AUTH.at < 30000) return AUTH.data;
  const data = await getJ('auth', null);
  AUTH = { data, at: Date.now() };
  return data;
}
const hashPw = (pw, salt) => crypto.pbkdf2Sync(String(pw), salt, 120000, 32, 'sha256').toString('hex');
const safeEq = (a, b) => { const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || '')); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const rand = n => crypto.randomBytes(n).toString('hex');
function checkPwShape(pw) { if (!pw || String(pw).length < 6) throw httpErr('weak', 'הסיסמה צריכה להיות לפחות 6 תווים'); }

async function setupPw(pw) {
  if (await getAuth(true)) throw httpErr('exists', 'כבר נקבעה סיסמה. התחבר איתה');
  checkPwShape(pw);
  const salt = rand(16);
  const data = { salt, hash: hashPw(pw, salt), token: rand(24), tickSecret: rand(12), fails: [], created: Date.now() };
  await setJ('auth', data);
  AUTH = { data, at: Date.now() };
  return { token: data.token };
}
async function login(pw) {
  const a = await getAuth(true);
  if (!a) throw httpErr('nosetup', 'עוד לא נקבעה סיסמה');
  const recent = (a.fails || []).filter(t => Date.now() - t < 15 * 60000);
  if (recent.length >= 10) throw httpErr('locked', 'יותר מדי ניסיונות שגויים. נסה שוב בעוד 15 דקות');
  if (!safeEq(hashPw(pw, a.salt), a.hash)) {
    await updateJ('auth', d => { d.fails = [...(d.fails || []).filter(t => Date.now() - t < 15 * 60000), Date.now()]; return d; }, a);
    AUTH = null;
    throw httpErr('auth', 'סיסמה שגויה');
  }
  if ((a.fails || []).length) { await updateJ('auth', d => { d.fails = []; return d; }, a); AUTH = null; }
  return { token: a.token };
}
async function changePw(pw) {
  checkPwShape(pw);
  const salt = rand(16);
  const next = await updateJ('auth', d => ({ ...d, salt, hash: hashPw(pw, salt), token: rand(24), fails: [] }), {});
  AUTH = { data: next, at: Date.now() };
  return { token: next.token };
}
export async function tickSecretOk(secret) {
  const a = await getAuth();
  return !!a && safeEq(secret, a.tickSecret);
}

/* ═══════════ settings / trainees / flags ═══════════ */
async function getSettings() { return { ...DEF_SETTINGS, ...(await getJ('settings', {})), icalUrl: ICAL_URL }; }
function publicSettings(s) {
  const o = { ...s };
  delete o.gaToken;
  o.hasBot = !!(s.gaId && s.gaToken);
  return o;
}
async function patchSettings(patch) {
  const next = await updateJ('settings', cur => ({ ...cur, ...patch }), {});
  await invalidateTick();
  return { ...DEF_SETTINGS, ...next };
}
async function getTrainees() {
  let t = await getJ('trainees', null);
  if (!t) {
    t = SEED.map((x, i) => ({ id: 't' + (i + 1), first: x[1], last: x[0], gender: x[2], active: true }));
    await setJ('trainees', t);
  }
  return t;
}
const fullName = t => (t.first + ' ' + t.last).trim();
/** local Sunday (yyyy-mm-dd) of the week that contains epoch */
export function weekKey(epoch) {
  const [y, m, d] = localDate(epoch).split('-').map(Number);
  const wd = localWeekday(epoch);
  return new Date(Date.UTC(y, m - 1, d) - wd * DAY).toISOString().slice(0, 10);
}
async function getKisufim() { return getJ('kisufim', {}); }
function kisIds(kis, epoch) {
  const w = kis[weekKey(epoch)] || {};
  return [w.m, w.f].filter(Boolean);
}
const AUD = { all: 'כולם', m: 'בנים', f: 'בנות' };
const skipWords = s => String(s.skipWords || '').split(/[,\n]/).map(w => w.trim().toLowerCase()).filter(Boolean);
// always breaks, whatever the settings list says: meals, and getting ready / showers
export const BUILTIN_BREAK = ['ארוחת', 'ארוחה', 'סעודה', 'התארגנות', 'מקלחות', 'מקלחת'];
const isSkip = (title, words) => { const t = String(title || '').toLowerCase(); return BUILTIN_BREAK.some(w => t.includes(w)) || words.some(w => t.includes(w)); };
const prune = (map, days) => { const lim = Date.now() - days * DAY; for (const k of Object.keys(map)) { const t = Number(String(k).split('_').pop()); if (t && t < lim) delete map[k]; } return map; };

/* ═══════════ calendar (iCal) ═══════════ */
let CAL = null; // { url, at, cal }
export function normalizeIcal(url) {
  let u = String(url || '').trim();
  if (!u) throw httpErr('noical', 'הדבק קישור iCal');
  u = u.replace(/^webcals?:\/\//i, 'https://');
  let parsed;
  try { parsed = new URL(u); } catch (e) { throw httpErr('ical', 'הקישור לא תקין'); }
  if (!/^https?:$/.test(parsed.protocol)) throw httpErr('ical', 'הקישור צריך להתחיל ב-https://');
  if (/calendar\.google\.com\/calendar\/(u\/\d\/)?(r|embed)/.test(u)) throw httpErr('ical', 'זה קישור לתצוגה של היומן, לא קישור iCal. צריך את הקישור שמסתיים ב-.ics');
  return parsed.toString();
}
async function fetchIcs(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 12000);
  let res;
  try {
    res = await fetch(url, { headers: { 'user-agent': 'nochechut/2', accept: 'text/calendar,text/plain,*/*' }, redirect: 'follow', signal: ctl.signal });
  } catch (e) {
    throw httpErr('ical', 'לא הצלחתי להוריד את היומן מהקישור');
  } finally { clearTimeout(timer); }
  if ([401, 403, 404].includes(res.status)) throw httpErr('ical', `הקישור ליומן לא נגיש (${res.status}). השתמש ב"כתובת סודית בפורמט iCal", או הפוך את היומן לציבורי`);
  if (!res.ok) throw httpErr('ical', 'היומן החזיר שגיאה ' + res.status);
  const text = await res.text();
  if (!/BEGIN:VCALENDAR/i.test(text)) throw httpErr('ical', 'הקישור לא מחזיר יומן iCal. צריך קישור שמסתיים ב-.ics');
  return text;
}
async function loadCal(s, force) {
  if (!s.icalUrl) throw httpErr('noical', 'עוד לא חיברת יומן. הדבק קישור iCal בהגדרות');
  if (!force && CAL && CAL.url === s.icalUrl && Date.now() - CAL.at < 60000) return CAL.cal;
  const cal = parseICS(await fetchIcs(s.icalUrl), TZ);
  CAL = { url: s.icalUrl, at: Date.now(), cal };
  return cal;
}
async function listEvents(from, to, s) {
  s = s || await getSettings();
  const cal = await loadCal(s);
  const flags = await getJ('flags', { requires: {}, muted: {}, alert: {} });
  const words = skipWords(s);
  return expand(cal, from, to).map(o => {
    if (o.allDay) {
      return { key: o.key, title: o.title, location: o.location, start: new Date(o.start).toISOString(), end: new Date(o.end).toISOString(), allDay: true, auto: false, override: null, requires: false, muted: true };
    }
    const auto = !isSkip(o.title, words);
    const ov = Object.prototype.hasOwnProperty.call(flags.requires || {}, o.key) ? !!flags.requires[o.key] : null;
    return {
      key: o.key, title: o.title, location: o.location,
      start: new Date(o.start).toISOString(), end: new Date(o.end).toISOString(),
      auto, override: ov, requires: ov === null ? auto : ov, muted: !!(flags.muted || {})[o.key],
      alertMin: Number((flags.alert || {})[o.key]) || null, // per-slot alert time; null = the default from settings
    };
  });
}
function datesBetween(from, to) {
  const out = [];
  for (let t = from; t < to + DAY && out.length < 45; t += DAY) {
    const d = localDate(Math.min(t, to - 1));
    if (!out.includes(d)) out.push(d);
  }
  const last = localDate(to - 1);
  if (!out.includes(last)) out.push(last);
  return out;
}
async function daysRecords(dates) {
  const maps = await Promise.all(dates.map(d => getJ('day/' + d, {})));
  const res = {};
  maps.forEach(m => Object.assign(res, m));
  return res;
}

/* ═══════════ attendance ═══════════ */
async function saveAttendance(r) {
  if (!r.key || !r.event || !r.event.start) throw httpErr('bad', 'חסרים פרטי משבצת');
  const audience = AUD[r.audience] ? r.audience : 'all';
  const marks = r.marks && typeof r.marks === 'object' ? { ...r.marks } : {};
  const trainees = await getTrainees();
  const kis = new Set(kisIds(await getKisufim(), Date.parse(r.event.start)));
  const inAud = t => t.active && (audience === 'all' || t.gender === audience);
  for (const id of Object.keys(marks)) if (marks[id] && marks[id].s === 'k' && !kis.has(id)) delete marks[id];
  for (const id of kis) marks[id] = { s: 'k' };
  const exp = trainees.filter(t => inAud(t) && !kis.has(t.id));
  const c = { p: 0, a: 0, l: 0, e: 0, u: 0, k: trainees.filter(t => inAud(t) && kis.has(t.id)).length, total: exp.length };
  exp.forEach(t => { const m = marks[t.id]; c[m && ['p', 'a', 'l', 'e'].includes(m.s) ? m.s : 'u']++; });
  const rec = {
    title: String(r.event.title || '').slice(0, 200) || 'נוכחות', start: r.event.start, end: r.event.end || r.event.start,
    audience, marks, counts: c, updated: localDate(Date.now()) + ' ' + localHM(Date.now()),
  };
  if (String(r.key).startsWith('adhoc_')) rec.adhoc = true;
  const date = localDate(Date.parse(r.event.start));
  await updateJ('day/' + date, m => { m[r.key] = rec; return m; }, {});
  return { counts: c, updated: rec.updated };
}

/* ═══════════ WhatsApp (Green-API) ═══════════ */
function gaBase(s) { return String(s.gaUrl || DEF_SETTINGS.gaUrl).trim().replace(/\/+$/, ''); }
async function ga(s, method, path, payload, query = '') {
  if (!s.gaId || !s.gaToken) throw httpErr('nobot', 'הבוט עוד לא מחובר');
  const url = `${gaBase(s)}/waInstance${encodeURIComponent(s.gaId)}/${path}/${encodeURIComponent(s.gaToken)}${query}`;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  let res;
  try {
    res = await fetch(url, { method, headers: { 'content-type': 'application/json' }, body: payload ? JSON.stringify(payload) : undefined, signal: ctl.signal });
  } catch (e) { throw httpErr('ga', 'אין חיבור לשרת של Green-API. בדוק את apiUrl'); } finally { clearTimeout(timer); }
  const text = await res.text();
  if (res.status === 401 || res.status === 403) throw httpErr('ga', 'פרטי הבוט שגויים (idInstance / apiTokenInstance)');
  if (res.status === 466) throw httpErr('ga', 'הגעת למגבלת התוכנית החינמית של Green-API (3 צ׳אטים בחודש)');
  if (res.status >= 300) throw httpErr('ga', `Green-API ${res.status}: ${text.slice(0, 160)}`);
  try { return text ? JSON.parse(text) : {}; } catch (e) { return {}; }
}
export function parseGaPaste(text) {
  const t = String(text || '');
  const m = t.match(/(https?:\/\/[^\s/]+)\/waInstance(\d+)\/[A-Za-z]+\/([A-Za-z0-9]{20,})/);
  if (m) return { gaUrl: m[1], gaId: m[2], gaToken: m[3] };
  return null;
}
async function sendGroup(s, text, kind) {
  if (!s.groupId) throw httpErr('nogroup', 'עוד לא נבחרה קבוצה לבוט');
  try {
    const r = await ga(s, 'POST', 'sendMessage', { chatId: s.groupId, message: text });
    await addLog(kind, text, 'נשלח ✓');
    return { id: r.idMessage || '' };
  } catch (e) {
    await addLog(kind, text, 'שגיאה: ' + e.message);
    throw e;
  }
}
async function addLog(kind, text, result) {
  try {
    await updateJ('log', arr => [{ time: new Date().toISOString(), kind, text: String(text).slice(0, 1500), result }, ...arr].slice(0, 60), []);
  } catch (e) { console.error('log failed', e); }
}

/* ═══════════ alerts (runs every minute) ═══════════ */
async function invalidateTick() {
  try { await updateJ('tick', t => { if (t) t.builtAt = 0; return t; }, null); } catch (e) { /* first run */ }
}
function alertText(template, it, minutes) {
  const s = Date.parse(it.start), e = Date.parse(it.end);
  return String(template || DEF_TEMPLATE)
    .replace(/\{דקות\}\s*דקות/g, minutes === 1 ? 'דקה' : '{דקות} דקות') // "בעוד דקה", not "בעוד 1 דקות"
    .replace(/\{דקות\}/g, String(minutes))
    .replace(/\{משבצת\}/g, it.title)
    .replace(/\{שעה\}/g, localHM(s) + '–' + localHM(e))
    .replace(/\{מיקום\}/g, it.location ? ' · ' + it.location : '');
}
async function rebuildTick(now, prev) {
  const s = await getSettings();
  const st = {
    v: TICK_V, builtAt: now, lastTick: now, on: false, reason: '', error: '', items: [],
    sent: prune({ ...((prev && prev.sent) || {}) }, 3),
    alertMin: Math.min(60, Math.max(1, Number(s.alertMin) || 5)), template: s.alertTemplate,
    ga: { gaUrl: s.gaUrl, gaId: s.gaId, gaToken: s.gaToken, groupId: s.groupId },
  };
  if (!s.alertsOn) st.reason = 'off';
  else if (!s.icalUrl) st.reason = 'noical';
  else if (!s.gaId || !s.gaToken || !s.groupId) st.reason = 'nobot';
  else {
    try {
      const evs = await listEvents(now - 60000, now + 26 * 3600000, s);
      st.items = evs.filter(e => e.requires && !e.muted && Date.parse(e.start) > now)
        .map(e => ({ key: e.key, title: e.title, start: e.start, end: e.end, location: e.location, min: e.alertMin || null }));
      st.on = true;
    } catch (e) {
      st.reason = 'error'; st.error = e.message;
      if (prev && prev.items && prev.on) { st.items = prev.items; st.on = true; }
    }
  }
  await setJ('tick', st);
  return st;
}
export async function runTick(nowArg) {
  const now = nowArg || Date.now();
  let st = await getJ('tick', null);
  if (!st || st.v !== TICK_V || now - st.builtAt > 15 * 60000) st = await rebuildTick(now, st);
  if (!st.on) return { sent: 0, reason: st.reason };
  let sent = 0;
  for (const it of st.items) {
    if (st.sent[it.key]) continue;
    const min = it.min || st.alertMin;
    const diff = Date.parse(it.start) - now;
    if (diff <= 0 || diff > min * 60000 + 45000) continue;
    const text = alertText(st.template, it, Math.min(min, Math.max(1, Math.round(diff / 60000))));
    try {
      await sendGroup(st.ga, text, 'התראה');
      st.sent[it.key] = now; sent++;
    } catch (e) { st.error = e.message; }
  }
  if (sent) await updateJ('tick', t => { if (!t) return st; t.sent = { ...t.sent, ...st.sent }; t.error = st.error; return t; }, st);
  return { sent };
}

/* ═══════════ AI (Gemini via Netlify AI Gateway) ═══════════ */
const HE_DAYS = ['ראשון', 'שני', 'שלישי', 'רביעי', 'חמישי', 'שישי', 'שבת'];
export function aiAvailable() { return !!process.env.GEMINI_API_KEY; }
async function gemini(system, user) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw httpErr('noai', 'ה-AI עוד לא פעיל באתר. ב-Netlify: Project configuration ← AI ← Enable, ואז פרסם שוב (מדריך, שלב 5)');
  const base = String(process.env.GOOGLE_GEMINI_BASE_URL || 'https://generativelanguage.googleapis.com').replace(/\/+$/, '');
  const models = [process.env.GEMINI_MODEL, 'gemini-3.5-flash', 'gemini-2.5-flash'].filter(Boolean);
  let lastErr = '';
  for (const model of models) {
    const res = await fetch(`${base}/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': key },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: system }] },
        contents: [{ role: 'user', parts: [{ text: user }] }],
        generationConfig: { temperature: 0.7 },
      }),
    });
    const j = await res.json().catch(() => ({}));
    if (res.status === 404 || res.status === 400 && /model/i.test(JSON.stringify(j))) { lastErr = (j.error && j.error.message) || 'model not found'; continue; }
    if (!res.ok) throw httpErr('ai', 'שגיאת AI (' + res.status + '): ' + ((j.error && j.error.message) || '').slice(0, 160));
    const parts = (((j.candidates || [])[0] || {}).content || {}).parts || [];
    const text = parts.filter(p => p.text && !p.thought).map(p => p.text).join('').trim();
    if (!text) throw httpErr('ai', 'ה-AI לא החזיר טקסט. נסה שוב');
    return text;
  }
  throw httpErr('ai', 'לא נמצא מודל Gemini זמין: ' + lastErr);
}
function buildContext(now, events, recs, trainees, s, todayStr) {
  const L = [];
  const byId = Object.fromEntries(trainees.map(t => [t.id, t]));
  const tag = t => fullName(t) + (t.gender === 'f' ? ' (נ)' : ' (ז)');
  const hm = iso => localHM(Date.parse(iso));
  L.push(`תאריך: יום ${HE_DAYS[localWeekday(now)]} ${localDate(now).split('-').reverse().join('.')}, השעה עכשיו ${localHM(now)}`);
  if (s.signature) L.push('חתימה רצויה בסוף ההודעה: ' + s.signature);
  L.push('', '=== הלו"ז של היום ===');
  if (!events.length) L.push('(אין משבצות ביומן)');
  let next = null;
  for (const e of events.filter(x => x.allDay)) L.push(`- כל היום: ${e.title}`);
  for (const e of events.filter(x => !x.allDay)) {
    const st = Date.parse(e.start), en = Date.parse(e.end);
    let line = `- ${hm(e.start)}–${hm(e.end)} ${e.title}`;
    if (e.location) line += ` (📍${e.location})`;
    if (!e.requires) line += ' [ארוחה/הפסקה]';
    if (st <= now && now < en) line += ' ← עכשיו';
    if (!next && e.requires && st > now) next = e;
    L.push(line);
  }
  if (next) L.push(`המשבצת הבאה: ${next.title} ב-${hm(next.start)}`);
  const allowed = (r, t) => !r.audience || r.audience === 'all' || t.gender === r.audience;
  const kisNow = kisIds(s._kis || {}, now).map(id => byId[id]).filter(Boolean);
  if (kisNow.length) L.push('', 'בכיסופים השבוע (לא נמצאים במכינה): ' + kisNow.map(tag).join(', '));
  L.push('', '=== נוכחות היום ===');
  const today = recs.filter(r => localDate(Date.parse(r.start)) === todayStr).sort((a, b) => a.start < b.start ? -1 : 1);
  if (!today.length) L.push('(עוד לא סומנה נוכחות היום)');
  for (const r of today) {
    const parts = { a: [], l: [], e: [] };
    for (const [id, m] of Object.entries(r.marks || {})) {
      const t = byId[id];
      if (t && allowed(r, t) && parts[m.s]) parts[m.s].push(tag(t) + (m.n ? ' – ' + m.n : ''));
    }
    const bits = [];
    if (parts.a.length) bits.push('חסרו: ' + parts.a.join(', '));
    if (parts.l.length) bits.push('איחרו: ' + parts.l.join(', '));
    if (parts.e.length) bits.push('באישור: ' + parts.e.join(', '));
    L.push(`- ${r.title} (${hm(r.start)}, ${AUD[r.audience] || 'כולם'}): ${bits.length ? bits.join(' | ') : 'כולם הגיעו'}`);
  }
  const stats = {};
  for (const r of recs) for (const [id, m] of Object.entries(r.marks || {})) {
    const t = byId[id];
    if (!t || !allowed(r, t) || (m.s !== 'a' && m.s !== 'l')) continue;
    (stats[id] = stats[id] || { a: 0, l: 0 })[m.s]++;
  }
  const n = (k, one, many) => (k === 1 ? one : k + ' ' + many);
  L.push('', '=== שבוע אחרון: חיסורים ואיחורים ===');
  const top = Object.keys(stats).sort((x, y) => (stats[y].a * 2 + stats[y].l) - (stats[x].a * 2 + stats[x].l)).slice(0, 15);
  if (!top.length) L.push('(אין חיסורים או איחורים רשומים)');
  for (const id of top) L.push(`- ${tag(byId[id])}: ${n(stats[id].a, 'חיסור אחד', 'חיסורים')}, ${n(stats[id].l, 'איחור אחד', 'איחורים')}`);
  const act = trainees.filter(t => t.active);
  L.push('', `=== החניכים (${act.length}) ===`);
  L.push('בנים: ' + act.filter(t => t.gender === 'm').map(fullName).join(', '));
  L.push('בנות: ' + act.filter(t => t.gender === 'f').map(fullName).join(', '));
  return L.join('\n');
}
const SYSTEM = [
  'אתה עוזר של מדריך/ה במכינה קדם-צבאית בישראל. התפקיד שלך: לנסח הודעת וואטסאפ אחת לקבוצת החניכים, לפי מה שהמדריך רוצה להעביר.',
  'כללים:',
  '- עברית טבעית, חמה וישירה, בגובה העיניים – כמו מדריך שכותב לחניכים שלו. קצר וברור, בדרך כלל 2–6 שורות.',
  '- השתמש בנתונים (לו"ז, נוכחות, שמות) כשהם קשורים לבקשה. אל תמציא שמות, שעות או עובדות שלא מופיעים בנתונים.',
  '- לקבוצה – לשון רבים ("חבר\'ה", "כולם"). לחניך/ה מסוימ/ת – לפי המגדר שברשימה. לקבוצה של בנות בלבד – לשון נקבה.',
  '- מותר לציין בשמם מי חסר או איחר, בטון ענייני ומכבד, בלי לעג או השפלה.',
  '- שיישמע כמו הודעה שמדריך כתב בעצמו, לא כמו בוט: בלי כותרות, בלי רשימות מעוצבות, ולכל היותר אימוג\'י אחד.',
  '- אפשר להדגיש מילה עם *כוכבית* (וואטסאפ), במידה.',
  '- החזר רק את נוסח ההודעה עצמה – בלי הקדמה, בלי הסברים ובלי מרכאות מסביב.',
].join('\n');
async function draft(r) {
  const instruction = String(r.instruction || '').trim();
  if (!instruction) throw httpErr('bad', 'כתוב מה אתה רוצה להעביר לקבוצה');
  const now = Date.now();
  const from = r.from ? Date.parse(r.from) : now - 12 * 3600000;
  const to = r.to ? Date.parse(r.to) : now + 12 * 3600000;
  const s = await getSettings();
  s._kis = await getKisufim();
  const trainees = await getTrainees();
  let events = [];
  try { events = await listEvents(from, to, s); } catch (e) { /* no calendar yet */ }
  const dates = datesBetween(from - 6 * DAY, to);
  const recs = Object.values(await daysRecords(dates));
  const ctx = buildContext(now, events, recs, trainees, s, localDate(from + 1));
  let user = ctx + '\n\n=== מה המדריך רוצה להעביר ===\n' + instruction;
  if (r.previous) user += '\n\n=== הטיוטה הקודמת ===\n' + String(r.previous).slice(0, 3000);
  if (r.feedback) user += '\n\n=== מה לשנות בטיוטה ===\n' + String(r.feedback).slice(0, 500);
  let text = await gemini(SYSTEM, user);
  text = text.replace(/^```[a-z]*\n?|```$/g, '').replace(/^["״“”]+|["״“”]+$/g, '').trim();
  return { text };
}

/* ═══════════ actions ═══════════ */
const ACTIONS = {
  async ping() {
    const s = await getSettings();
    let t = await getJ('tick', null);
    if (t && (!t.builtAt || t.v !== TICK_V)) { try { t = await rebuildTick(Date.now(), t); } catch (e) { /* keep old */ } }
    const next = t && t.on ? (t.items || []).find(i => !t.sent[i.key] && Date.parse(i.start) > Date.now()) : null;
    return {
      version: VERSION, settings: publicSettings(s), ai: aiAvailable(),
      health: t ? { lastTick: t.lastTick, on: t.on, reason: t.reason, error: t.error || '', next: next ? { title: next.title, start: next.start } : null } : null,
      tickUrlPath: '/api?tick=' + ((await getAuth()) || {}).tickSecret,
    };
  },
  async saveSettings(r) {
    const p = r.patch || {};
    const patch = {};
    if ('icalUrl' in p) {
      if (!p.icalUrl) { patch.icalUrl = ''; patch.calName = ''; }
      else {
        const url = normalizeIcal(p.icalUrl);
        const cal = parseICS(await fetchIcs(url), TZ);
        const now = Date.now();
        const upcoming = expand(cal, now - 30 * DAY, now + 30 * DAY).filter(o => !o.allDay).length;
        patch.icalUrl = url; patch.calName = cal.name || 'היומן שלי';
        CAL = { url, at: Date.now(), cal };
        patch._check = { events: cal.events.length, upcoming };
      }
    }
    if ('skipWords' in p) patch.skipWords = String(p.skipWords).slice(0, 1000);
    if ('signature' in p) patch.signature = String(p.signature).slice(0, 200);
    if ('alertsOn' in p) patch.alertsOn = !!p.alertsOn;
    if ('alertMin' in p) patch.alertMin = Math.min(60, Math.max(1, Math.round(Number(p.alertMin) || 5)));
    if ('alertTemplate' in p) patch.alertTemplate = String(p.alertTemplate).slice(0, 1000) || DEF_TEMPLATE;
    const check = patch._check; delete patch._check;
    const s = await patchSettings(patch);
    return { settings: publicSettings(s), check };
  },
  async events(r) {
    const from = Date.parse(r.from), to = Date.parse(r.to);
    if (!(to > from) || to - from > 40 * DAY) throw httpErr('bad', 'טווח תאריכים לא תקין');
    const recs = await daysRecords(datesBetween(from, to));
    let evs;
    try { evs = await listEvents(from, to); }
    catch (e) {
      const adhocOnly = Object.keys(recs).some(k => k.startsWith('adhoc_'));
      if (e.code !== 'noical' || !adhocOnly) throw e;
      evs = [];
    }
    for (const [key, x] of Object.entries(recs)) {
      if (!x.adhoc) continue;
      const st = Date.parse(x.start);
      if (st < from || st >= to) continue;
      evs.push({ key, title: x.title, location: '', start: x.start, end: x.end, auto: true, override: null, requires: true, muted: true, adhoc: true });
    }
    evs.sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));
    evs.forEach(e => { const x = recs[e.key]; e.att = x ? { counts: x.counts, updated: x.updated, audience: x.audience, absent: absentIds(x) } : null; });
    return evs;
  },
  async attendance(r) {
    const date = localDate(Date.parse(r.start));
    const m = await getJ('day/' + date, {});
    return m[r.key] ? { key: r.key, ...m[r.key] } : null;
  },
  saveAttendance,
  async range(r) {
    const from = Date.parse(r.from), to = Date.parse(r.to);
    const recs = await daysRecords(datesBetween(from, to));
    return Object.entries(recs).map(([key, v]) => ({ key, ...v })).filter(v => Date.parse(v.start) >= from && Date.parse(v.start) < to);
  },
  trainees: getTrainees,
  async saveTrainees(r) {
    const list = (Array.isArray(r.list) ? r.list : []).filter(t => t && t.id && (t.first || t.last)).slice(0, 300)
      .map(t => ({ id: String(t.id).slice(0, 40), first: String(t.first || '').trim().slice(0, 60), last: String(t.last || '').trim().slice(0, 60), gender: t.gender === 'f' ? 'f' : 'm', active: t.active !== false }));
    await setJ('trainees', list);
    return list;
  },
  async setFlag(r) {
    const field = ['muted', 'alert'].includes(r.field) ? r.field : 'requires';
    if (field === 'alert' && r.value != null && ![1, 3, 5].includes(Number(r.value))) throw httpErr('bad', 'זמן התראה לא תקין');
    await updateJ('flags', f => {
      f[field] = prune(f[field] || {}, 60);
      if (r.value === null || r.value === undefined || (field === 'muted' && !r.value)) delete f[field][r.key];
      else f[field][r.key] = field === 'alert' ? Number(r.value) : !!r.value;
      return f;
    }, { requires: {}, muted: {}, alert: {} });
    await invalidateTick();
    return true;
  },
  // bot
  async botSave(r) {
    let creds = parseGaPaste(r.paste);
    if (!creds) creds = { gaUrl: String(r.gaUrl || DEF_SETTINGS.gaUrl).trim(), gaId: String(r.gaId || '').replace(/\D/g, ''), gaToken: String(r.gaToken || '').trim() };
    if (!creds.gaToken) { const cur = await getSettings(); if (cur.gaId === creds.gaId) creds.gaToken = cur.gaToken; }
    if (!creds.gaId || !creds.gaToken) throw httpErr('bad', 'חסרים idInstance או apiTokenInstance');
    if (!/^https?:\/\//.test(creds.gaUrl)) creds.gaUrl = 'https://' + creds.gaUrl;
    const st = await ga(creds, 'GET', 'getStateInstance');
    const s = await patchSettings(creds);
    return { state: st.stateInstance || 'unknown', settings: publicSettings(s) };
  },
  async botQr() {
    const s = await getSettings();
    const st = await ga(s, 'GET', 'getStateInstance');
    if (st.stateInstance === 'authorized') return { type: 'alreadyLogged', state: 'authorized' };
    const q = await ga(s, 'GET', 'qr');
    return { type: q.type, message: q.message, state: st.stateInstance };
  },
  async botState() {
    const s = await getSettings();
    if (!s.gaId || !s.gaToken) return { state: 'notSet' };
    const st = await ga(s, 'GET', 'getStateInstance');
    return { state: st.stateInstance || 'unknown' };
  },
  async groups() {
    const s = await getSettings();
    const list = await ga(s, 'GET', 'getContacts', null, '?group=true');
    return (Array.isArray(list) ? list : [])
      .filter(x => x.type === 'group' || /@g\.us$/.test(x.id))
      .map(x => ({ id: x.id, name: x.name || x.contactName || x.id }))
      .sort((a, b) => a.name.localeCompare(b.name, 'he'));
  },
  async botGroup(r) {
    if (!/@g\.us$/.test(String(r.id || ''))) throw httpErr('bad', 'קבוצה לא תקינה');
    const s = await patchSettings({ groupId: r.id, groupName: String(r.name || '').slice(0, 100) });
    return publicSettings(s);
  },
  async botDisconnect() {
    const s = await patchSettings({ gaId: '', gaToken: '', groupId: '', groupName: '' });
    return publicSettings(s);
  },
  async testBot() { return sendGroup(await getSettings(), '✅ בדיקה: הבוט של אפליקציית הנוכחות מחובר לקבוצה', 'בדיקה'); },
  async send(r) {
    const text = String(r.text || '').trim();
    if (!text) throw httpErr('bad', 'ההודעה ריקה');
    return sendGroup(await getSettings(), text.slice(0, 15000), r.kind === 'AI' ? 'AI' : r.kind === 'נוכחות' ? 'נוכחות' : 'ידני');
  },
  async calStatus(r) {
    const s = await getSettings();
    try {
      const cal = await loadCal(s, !!r.force);
      const now = Date.now();
      const upcoming = expand(cal, now - DAY, now + 30 * DAY).filter(o => !o.allDay).length;
      if (cal.name && cal.name !== s.calName) await patchSettings({ calName: cal.name });
      return { ok: true, name: cal.name || 'יומן המכינה', events: cal.events.length, upcoming, fetchedAt: CAL ? CAL.at : now };
    } catch (e) {
      return { ok: false, error: e.message, fetchedAt: Date.now() };
    }
  },
  async deleteAdhoc(r) {
    if (!String(r.key || '').startsWith('adhoc_')) throw httpErr('bad', 'אפשר למחוק רק נוכחות בלי משבצת');
    const date = localDate(Date.parse(r.start));
    await updateJ('day/' + date, m => { delete m[r.key]; return m; }, {});
    return true;
  },
  async kisufim() { return getKisufim(); },
  async setKisufim(r) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(r.week || ''))) throw httpErr('bad', 'שבוע לא תקין');
    const trainees = await getTrainees();
    const ok = (id, g) => id == null || id === '' || trainees.some(t => t.id === id && t.gender === g);
    if (!ok(r.m, 'm') || !ok(r.f, 'f')) throw httpErr('bad', 'צריך לבחור בן אחד ובת אחת');
    const lim = new Date(Date.now() - 120 * DAY).toISOString().slice(0, 10);
    return updateJ('kisufim', k => {
      for (const w of Object.keys(k)) if (w < lim) delete k[w];
      const cur = k[r.week] || {};
      const next = { m: 'm' in r ? (r.m || null) : cur.m || null, f: 'f' in r ? (r.f || null) : cur.f || null };
      if (!next.m && !next.f) delete k[r.week]; else k[r.week] = next;
      return k;
    }, {});
  },
  draft,
  async log(r) { return (await getJ('log', [])).slice(0, Math.min(60, Number(r.limit) || 20)); },
  async changePw(r) { return changePw(r.newPw); },
  async runTickNow() { return runTick(); },
};
function absentIds(rec) {
  const out = [];
  for (const [id, m] of Object.entries(rec.marks || {})) if (m.s === 'a') out.push(id);
  return out.slice(0, 40);
}

export async function handle(body) {
  const a = body && body.action;
  if (a === 'status') { const au = await getAuth(true); return { needsSetup: !au, version: VERSION }; }
  if (a === 'setup') return setupPw(body.pw);
  if (a === 'login') return login(body.pw);
  const au = await getAuth();
  if (!au) throw httpErr('nosetup', 'עוד לא נקבעה סיסמה');
  if (!safeEq(body.token, au.token)) {
    const fresh = await getAuth(true);
    if (!fresh || !safeEq(body.token, fresh.token)) throw httpErr('auth', 'צריך להתחבר מחדש');
  }
  const fn = ACTIONS[a];
  if (!fn) throw httpErr('bad', 'פעולה לא מוכרת');
  return fn(body);
}
