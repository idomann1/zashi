// ─────────────────────────────────────────────────────────────
//  iCal (.ics) reader: events, recurring events (RRULE),
//  exceptions (EXDATE), moved/cancelled instances (RECURRENCE-ID),
//  time zones and daylight saving. No external libraries.
// ─────────────────────────────────────────────────────────────

export const DEFAULT_TZ = 'Asia/Jerusalem';
const DAY = 86400000;
const WD = { SU: 0, MO: 1, TU: 2, WE: 3, TH: 4, FR: 5, SA: 6 };
const pad = n => String(n).padStart(2, '0');

/* ── time zones ── */
const DTF = new Map();
function dtf(tz) {
  let f = DTF.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric',
      hour: 'numeric', minute: 'numeric', second: 'numeric', weekday: 'short',
    });
    DTF.set(tz, f);
  }
  return f;
}
export function validTz(tz) {
  try { dtf(tz); return true; } catch (e) { return false; }
}
function mapTz(tz) {
  if (!tz) return null;
  if (/israel|jerusalem|tel.?aviv/i.test(tz)) return 'Asia/Jerusalem';
  if (/^(utc|gmt|z)$/i.test(tz)) return 'UTC';
  return null;
}
export function tzOffset(tz, epoch) {
  const p = {};
  for (const x of dtf(tz).formatToParts(new Date(epoch))) p[x.type] = x.value;
  const asUTC = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second);
  return asUTC - Math.floor(epoch / 1000) * 1000;
}
/** wall-clock time (expressed as Date.UTC of its fields) in tz → real instant */
export function wallToEpoch(naive, tz) {
  if (tz === 'UTC') return naive;
  const off = tzOffset(tz, naive);
  let t = naive - off;
  const off2 = tzOffset(tz, t);
  if (off2 !== off) t = naive - off2;
  return t;
}
export function epochToWall(epoch, tz = DEFAULT_TZ) { return epoch + tzOffset(tz, epoch); }
export function localDate(epoch, tz = DEFAULT_TZ) { return new Date(epochToWall(epoch, tz)).toISOString().slice(0, 10); }
export function localHM(epoch, tz = DEFAULT_TZ) { const d = new Date(epochToWall(epoch, tz)); return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()); }
export function localWeekday(epoch, tz = DEFAULT_TZ) { return new Date(epochToWall(epoch, tz)).getUTCDay(); }

/* ── parsing ── */
function unfold(text) {
  return String(text).replace(/^﻿/, '').replace(/\r\n?/g, '\n').replace(/\n[ \t]/g, '');
}
function parseLine(line) {
  let i = 0, q = false;
  for (; i < line.length; i++) {
    const c = line[i];
    if (c === '"') q = !q;
    else if (c === ':' && !q) break;
  }
  const head = line.slice(0, i);
  const value = line.slice(i + 1);
  const parts = head.split(';');
  const name = parts.shift().toUpperCase();
  const params = {};
  for (const p of parts) {
    const j = p.indexOf('=');
    if (j > 0) params[p.slice(0, j).toUpperCase()] = p.slice(j + 1).replace(/^"|"$/g, '');
  }
  return { name, params, value };
}
const unescapeText = s => String(s || '').replace(/\\n/gi, '\n').replace(/\\([,;\\])/g, '$1').trim();

function parseDT(value, params, defTz) {
  const v = String(value || '').trim();
  if (params.VALUE === 'DATE' || /^\d{8}$/.test(v)) {
    return { naive: Date.UTC(+v.slice(0, 4), +v.slice(4, 6) - 1, +v.slice(6, 8)), allDay: true, utc: false, tz: defTz };
  }
  const m = v.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})?(Z)?$/);
  if (!m) return null;
  const naive = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  if (m[7]) return { naive, utc: true, tz: 'UTC', allDay: false };
  let tz = params.TZID ? params.TZID.replace(/^\/+/, '') : defTz;
  if (!validTz(tz)) tz = mapTz(tz) || defTz;
  return { naive, utc: false, tz, allDay: false };
}
export const dtEpoch = dt => (dt.utc ? dt.naive : wallToEpoch(dt.naive, dt.tz));

function parseDuration(v) {
  const m = String(v || '').match(/^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/);
  if (!m) return null;
  const ms = (+(m[2] || 0) * 7 * DAY) + (+(m[3] || 0) * DAY) + (+(m[4] || 0) * 3600000) + (+(m[5] || 0) * 60000) + (+(m[6] || 0) * 1000);
  return m[1] === '-' ? -ms : ms;
}

export function parseICS(text, defaultTz = DEFAULT_TZ) {
  const lines = unfold(text).split('\n');
  const cal = { name: '', tz: defaultTz, events: [] };
  let ev = null, depth = 0;
  // first pass for calendar time zone
  for (const raw of lines) {
    if (/^X-WR-TIMEZONE:/i.test(raw)) {
      const tz = raw.slice(raw.indexOf(':') + 1).trim();
      if (validTz(tz)) cal.tz = tz;
      break;
    }
  }
  for (const raw of lines) {
    if (!raw) continue;
    const { name, params, value } = parseLine(raw);
    if (name === 'BEGIN') {
      if (value.toUpperCase() === 'VEVENT' && !ev) { ev = { exdates: [], rdates: [] }; depth = 0; }
      else if (ev) depth++;
      continue;
    }
    if (name === 'END') {
      if (ev && depth > 0) { depth--; continue; }
      if (value.toUpperCase() === 'VEVENT' && ev) { cal.events.push(ev); ev = null; }
      continue;
    }
    if (!ev) {
      if (name === 'X-WR-CALNAME') cal.name = unescapeText(value);
      continue;
    }
    if (depth > 0) continue; // inside VALARM etc.
    switch (name) {
      case 'UID': ev.uid = value.trim(); break;
      case 'SUMMARY': ev.summary = unescapeText(value); break;
      case 'LOCATION': ev.location = unescapeText(value); break;
      case 'DESCRIPTION': ev.description = unescapeText(value).slice(0, 500); break;
      case 'STATUS': ev.status = value.trim().toUpperCase(); break;
      case 'DTSTART': ev.dtstart = parseDT(value, params, cal.tz); break;
      case 'DTEND': ev.dtend = parseDT(value, params, cal.tz); break;
      case 'DURATION': ev.duration = parseDuration(value); break;
      case 'RRULE': ev.rrule = value.trim(); break;
      case 'RECURRENCE-ID': ev.recurrenceId = parseDT(value, params, cal.tz); break;
      case 'EXDATE':
        value.split(',').forEach(v => { const d = parseDT(v, params, cal.tz); if (d) ev.exdates.push(d); });
        break;
      case 'RDATE':
        if (params.VALUE !== 'PERIOD') value.split(',').forEach(v => { const d = parseDT(v, params, cal.tz); if (d) ev.rdates.push(d); });
        break;
    }
  }
  return cal;
}

/* ── recurrence ── */
function parseRule(str) {
  const r = {};
  String(str).split(';').forEach(kv => {
    const [k, v] = kv.split('=');
    if (k && v !== undefined) r[k.toUpperCase()] = v;
  });
  return {
    freq: (r.FREQ || '').toUpperCase(),
    interval: Math.max(1, parseInt(r.INTERVAL || '1', 10) || 1),
    count: r.COUNT ? parseInt(r.COUNT, 10) : null,
    until: r.UNTIL ? parseDT(r.UNTIL, {}, 'UTC') : null,
    byday: r.BYDAY ? r.BYDAY.split(',').map(s => { const m = s.trim().toUpperCase().match(/^([+-]?\d+)?(SU|MO|TU|WE|TH|FR|SA)$/); return m ? { n: m[1] ? parseInt(m[1], 10) : 0, d: WD[m[2]] } : null; }).filter(Boolean) : null,
    bymonthday: r.BYMONTHDAY ? r.BYMONTHDAY.split(',').map(Number).filter(n => n) : null,
    bymonth: r.BYMONTH ? r.BYMONTH.split(',').map(Number).filter(n => n) : null,
    wkst: WD[(r.WKST || 'MO').toUpperCase()] ?? 1,
  };
}
const ymd = n => { const d = new Date(n); return [d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()]; };
const timeOfDay = n => ((n % DAY) + DAY) % DAY;
const daysInMonth = (y, m) => new Date(Date.UTC(y, m + 1, 0)).getUTCDate();

/** naive start times (wall-clock) generated by RRULE, from dtstart up to limitNaive */
function ruleNaives(rule, dtstart, limitNaive, untilCheck) {
  const out = [];
  const start = dtstart.naive;
  const tod = timeOfDay(start);
  let emitted = 0, guard = 0;
  const done = () => (rule.count != null && emitted >= rule.count);
  const emit = n => {
    if (n < start || done()) return false;
    if (untilCheck(n)) return 'stop';
    if (rule.bymonth && !rule.bymonth.includes(new Date(n).getUTCMonth() + 1)) return false;
    emitted++;
    if (n <= limitNaive) out.push(n);
    return true;
  };
  const f = rule.freq;
  if (f === 'DAILY') {
    for (let i = 0; guard++ < 60000; i++) {
      const n = start + i * rule.interval * DAY;
      if (n > limitNaive) break;
      if (rule.byday && !rule.byday.some(b => b.d === new Date(n).getUTCDay())) continue;
      if (rule.bymonthday && !rule.bymonthday.includes(new Date(n).getUTCDate())) continue;
      if (emit(n) === 'stop' || done() || n > limitNaive) break;
    }
  } else if (f === 'WEEKLY') {
    const days = (rule.byday && rule.byday.length ? rule.byday.map(b => b.d) : [new Date(start).getUTCDay()])
      .filter((v, i, a) => a.indexOf(v) === i)
      .sort((a, b) => ((a - rule.wkst + 7) % 7) - ((b - rule.wkst + 7) % 7));
    const sDay = start - tod;
    const weekStart = sDay - ((new Date(sDay).getUTCDay() - rule.wkst + 7) % 7) * DAY;
    outer: for (let w = 0; guard++ < 20000; w++) {
      const base = weekStart + w * rule.interval * 7 * DAY;
      if (base > limitNaive) break;
      for (const d of days) {
        const n = base + ((d - rule.wkst + 7) % 7) * DAY + tod;
        const r = emit(n);
        if (r === 'stop' || done() || n > limitNaive) break outer;
      }
    }
  } else if (f === 'MONTHLY') {
    const [sy, sm, sd] = ymd(start);
    outer: for (let i = 0; guard++ < 5000; i++) {
      const tm = sm + i * rule.interval;
      const y = sy + Math.floor(tm / 12), m = ((tm % 12) + 12) % 12;
      const first = Date.UTC(y, m, 1);
      if (first > limitNaive) break;
      const dim = daysInMonth(y, m);
      let dates = [];
      if (rule.bymonthday) dates = rule.bymonthday.map(d => (d > 0 ? d : dim + d + 1)).filter(d => d >= 1 && d <= dim);
      else if (rule.byday) {
        for (const b of rule.byday) {
          const all = [];
          for (let d = 1; d <= dim; d++) if (new Date(Date.UTC(y, m, d)).getUTCDay() === b.d) all.push(d);
          if (!b.n) dates.push(...all);
          else { const pick = b.n > 0 ? all[b.n - 1] : all[all.length + b.n]; if (pick) dates.push(pick); }
        }
      } else if (sd <= dim) dates = [sd];
      dates = [...new Set(dates)].sort((a, b) => a - b);
      for (const d of dates) {
        const n = Date.UTC(y, m, d) + tod;
        const r = emit(n);
        if (r === 'stop' || done()) break outer;
      }
    }
  } else if (f === 'YEARLY') {
    const [sy, sm, sd] = ymd(start);
    outer: for (let i = 0; guard++ < 300; i++) {
      const y = sy + i * rule.interval;
      if (Date.UTC(y, 0, 1) > limitNaive) break;
      const months = rule.bymonth ? rule.bymonth.map(x => x - 1) : [sm];
      for (const m of months) {
        const dim = daysInMonth(y, m);
        const ds = rule.bymonthday ? rule.bymonthday.map(d => (d > 0 ? d : dim + d + 1)) : [sd];
        for (const d of ds.filter(d => d >= 1 && d <= dim).sort((a, b) => a - b)) {
          const r = emit(Date.UTC(y, m, d) + tod);
          if (r === 'stop' || done()) break outer;
        }
      }
    }
  } else {
    emit(start);
  }
  return out;
}

function eventKey(uid, originalStart) {
  const u = String(uid || 'ev').replace(/@google\.com$/i, '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60) || 'ev';
  return u + '_' + originalStart;
}

/** all occurrences that overlap [from, to) — epoch ms */
export function expand(cal, from, to) {
  const out = [];
  const overrides = new Map();
  for (const ev of cal.events) {
    if (ev.recurrenceId && ev.dtstart) {
      const k = dtEpoch(ev.recurrenceId);
      if (!overrides.has(ev.uid)) overrides.set(ev.uid, new Map());
      overrides.get(ev.uid).set(k, ev);
    }
  }
  const push = (ev, sEpoch, eEpoch, origEpoch) => {
    if (eEpoch <= from || sEpoch >= to) return;
    if (eEpoch === sEpoch && (sEpoch < from || sEpoch >= to)) return;
    out.push({
      key: eventKey(ev.uid, origEpoch),
      uid: ev.uid,
      title: ev.summary || '(ללא שם)',
      location: ev.location || '',
      start: sEpoch,
      end: Math.max(eEpoch, sEpoch),
      allDay: !!ev.dtstart.allDay,
    });
  };
  const durationOf = ev => {
    const s = ev.dtstart;
    if (ev.dtend) {
      if (ev.dtend.tz === s.tz && ev.dtend.utc === s.utc) return { naive: ev.dtend.naive - s.naive };
      return { epoch: dtEpoch(ev.dtend) - dtEpoch(s) };
    }
    if (ev.duration != null) return { naive: ev.duration };
    return { naive: s.allDay ? DAY : 0 };
  };
  const endFrom = (s, naiveStart, dur) => {
    const se = dtEpoch({ ...s, naive: naiveStart });
    const ee = dur.naive != null ? dtEpoch({ ...s, naive: naiveStart + dur.naive }) : se + dur.epoch;
    return [se, ee];
  };

  for (const ev of cal.events) {
    if (!ev.dtstart || ev.recurrenceId) continue;
    if (ev.status === 'CANCELLED') continue;
    const s = ev.dtstart;
    const dur = durationOf(ev);
    if (!ev.rrule && !ev.rdates.length) {
      const [se, ee] = endFrom(s, s.naive, dur);
      push(ev, se, ee, se);
      continue;
    }
    const ovr = overrides.get(ev.uid);
    const ex = new Set(ev.exdates.map(dtEpoch));
    const limitNaive = to + 2 * DAY;
    let naives = [];
    if (ev.rrule) {
      const rule = parseRule(ev.rrule);
      let untilCheck = () => false;
      if (rule.until) {
        if (rule.until.allDay) { const lim = rule.until.naive + DAY - 1; untilCheck = n => n > lim; }
        else if (rule.until.utc && !s.utc) { const lim = rule.until.naive; untilCheck = n => dtEpoch({ ...s, naive: n }) > lim; }
        else { const lim = rule.until.naive; untilCheck = n => n > lim; }
      }
      naives = ruleNaives(rule, s, limitNaive, untilCheck);
    } else naives = [s.naive];
    for (const r of ev.rdates) naives.push(r.utc && !s.utc ? epochToWall(r.naive, s.tz) : r.naive);
    const seen = new Set();
    for (const n of naives.sort((a, b) => a - b)) {
      const [se, ee] = endFrom(s, n, dur);
      if (seen.has(se)) continue;
      seen.add(se);
      if (ex.has(se)) continue;
      if (ovr && ovr.has(se)) continue; // replaced by an override below
      push(ev, se, ee, se);
    }
  }
  for (const [, map] of overrides) {
    for (const [orig, ev] of map) {
      if (ev.status === 'CANCELLED') continue;
      const s = ev.dtstart;
      const dur = durationOf(ev);
      const [se, ee] = endFrom(s, s.naive, dur);
      push(ev, se, ee, orig);
    }
  }
  return out.sort((a, b) => a.start - b.start || a.end - b.end);
}
