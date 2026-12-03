// ─────────────────────────────────────────────────────────────
//  נוכחות מכינה · server logic (Netlify Functions + Blobs)
// ─────────────────────────────────────────────────────────────
import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { parseICS, expand, localDate, localHM, localWeekday, DEFAULT_TZ } from './ical.mjs';

export const VERSION = '2.7.0';
// יומן המכינה – קבוע באפליקציה
export const ICAL_URL = 'https://calendar.google.com/calendar/ical/713d99d4679457d06e2857710ef7f613fff7115c84498e13d3c2ccd6da11d50c%40group.calendar.google.com/public/basic.ics';
const TZ = DEFAULT_TZ;
const DAY = 86400000;

export const DEF_SKIP = 'ארוחת, ארוחה, סעודה, הפסקה, הפסקת, breakfast, lunch, dinner, break';
const DEF_SETTINGS = { icalUrl: ICAL_URL, calName: '', skipWords: DEF_SKIP, signature: '' };
// left over from the WhatsApp bot (removed in 2.5): never sent to the app
const OLD_BOT_KEYS = ['gaUrl', 'gaId', 'gaToken', 'groupId', 'groupName', 'alertsOn', 'alertMin', 'alertTemplate'];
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

/* ═══════════ settings / trainees / flags ═══════════ */
async function getSettings() { return { ...DEF_SETTINGS, ...(await getJ('settings', {})), icalUrl: ICAL_URL }; }
function publicSettings(s) {
  const o = { ...s };
  OLD_BOT_KEYS.forEach(k => delete o[k]);
  return o;
}
async function patchSettings(patch) {
  const next = await updateJ('settings', cur => ({ ...cur, ...patch }), {});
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
  const flags = await getJ('flags', { requires: {} });
  const words = skipWords(s);
  return expand(cal, from, to).map(o => {
    if (o.allDay) {
      return { key: o.key, title: o.title, location: o.location, start: new Date(o.start).toISOString(), end: new Date(o.end).toISOString(), allDay: true, auto: false, override: null, requires: false };
    }
    const auto = !isSkip(o.title, words);
    const ov = Object.prototype.hasOwnProperty.call(flags.requires || {}, o.key) ? !!flags.requires[o.key] : null;
    return {
      key: o.key, title: o.title, location: o.location,
      start: new Date(o.start).toISOString(), end: new Date(o.end).toISOString(),
      auto, override: ov, requires: ov === null ? auto : ov,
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

/* ═══════════ daily summary ═══════════ */
const counted = c => !!c && c.total > 0 && c.u < c.total; // a slot counts once someone in it was marked
// a whole day in one line: present on average (late counts as present) out of the average expected
export function sumCounts(list) {
  const cs = list.filter(counted);
  if (!cs.length) return null;
  const s = cs.reduce((o, c) => { o.in += c.p + c.l; o.total += c.total; o.a += c.a; o.l += c.l; o.e += c.e; return o; }, { in: 0, total: 0, a: 0, l: 0, e: 0 });
  return { n: cs.length, present: +(s.in / cs.length).toFixed(2), total: +(s.total / cs.length).toFixed(2), pct: Math.round(s.in / s.total * 100), a: s.a, l: s.l, e: s.e };
}

// a whole period for the export: a summary per day, and per trainee how many slots they were present, late, absent or on a permit
export function reportOf(recs) {
  const byDay = {}, people = {};
  for (const r of recs) {
    if (!r || !counted(r.counts)) continue;
    (byDay[r.date] = byDay[r.date] || []).push(r.counts);
    for (const [id, m] of Object.entries(r.marks || {})) {
      if (!m || !['p', 'a', 'l', 'e'].includes(m.s)) continue;
      const x = people[id] = people[id] || { p: 0, a: 0, l: 0, e: 0 };
      x[m.s]++;
    }
  }
  const days = {};
  for (const [d, cs] of Object.entries(byDay)) days[d] = sumCounts(cs);
  return { days, people };
}

/* ═══════════ actions ═══════════ */
const ACTIONS = {
  async ping() {
    return { version: VERSION, settings: publicSettings(await getSettings()) };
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
      evs.push({ key, title: x.title, location: '', start: x.start, end: x.end, auto: true, override: null, requires: true, adhoc: true });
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
  async days(r) { // the calendar in settings: one summary per day that has attendance
    const from = Date.parse(r.from), to = Date.parse(r.to);
    if (!(to > from)) throw httpErr('bad', 'טווח תאריכים לא תקין');
    const dates = datesBetween(from, to);
    const maps = await Promise.all(dates.map(d => getJ('day/' + d, {})));
    const out = {};
    dates.forEach((d, i) => { const sm = sumCounts(Object.values(maps[i] || {}).map(x => x && x.counts)); if (sm) out[d] = sm; });
    return out;
  },
  async report(r) { // the export in settings: up to a year, read in batches
    const from = Date.parse(r.from), to = Date.parse(r.to);
    if (!(to > from) || to - from > 370 * DAY) throw httpErr('bad', 'טווח תאריכים לא תקין');
    const dates = [];
    for (let t = from + 12 * 3600e3; t < to; t += DAY) { const d = localDate(t); if (!dates.includes(d)) dates.push(d); } // midday, so a clock change never skips a date
    const recs = [];
    for (let i = 0; i < dates.length; i += 25) {
      const part = dates.slice(i, i + 25), maps = await Promise.all(part.map(d => getJ('day/' + d, {})));
      part.forEach((d, j) => Object.values(maps[j] || {}).forEach(x => recs.push({ ...x, date: d })));
    }
    return reportOf(recs);
  },
  trainees: getTrainees,
  async saveTrainees(r) {
    const list = (Array.isArray(r.list) ? r.list : []).filter(t => t && t.id && (t.first || t.last)).slice(0, 300)
      .map(t => ({ id: String(t.id).slice(0, 40), first: String(t.first || '').trim().slice(0, 60), last: String(t.last || '').trim().slice(0, 60), gender: t.gender === 'f' ? 'f' : 'm', active: t.active !== false }));
    await setJ('trainees', list);
    return list;
  },
  async setFlag(r) { // does this slot need attendance? null = decide by its name
    if (r.field && r.field !== 'requires') return true; // old alert flags from the bot era: nothing to do
    await updateJ('flags', f => {
      f.requires = prune(f.requires || {}, 60);
      if (r.value === null || r.value === undefined) delete f.requires[r.key];
      else f.requires[r.key] = !!r.value;
      return f;
    }, { requires: {} });
    return true;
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
  async changePw(r) { return changePw(r.newPw); },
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
