/**
 * One Team backend (Cloudflare Worker + one Durable Object)
 *
 * Everything lives in a single Durable Object ("main"), so every change is applied one at a time and every
 * phone sees the same data immediately. There is no KV namespace to set up.
 *
 * Roles
 *   owner       you. Everything, including making other administrators. Exactly one.
 *   admin       all departments: import schedules, edit days and crew start times, manage crew + PINs, make department admins.
 *   deptadmin   same powers, but only inside the departments they are assigned.
 *   member      read-only. Sees the whole crew schedule.
 *
 * Sign-in
 *   Members and admins sign in with name + PIN. Admin powers stay locked until the admin re-enters their PIN ("unlock",
 *   valid 15 minutes since the last admin action). A lost phone therefore cannot change the schedule.
 *   First time in: a person "joins" with the join code of their department (admins can see and renew it) and picks a PIN.
 *   The owner joins with the SETUP_CODE secret.
 *
 * Secrets / variables (wrangler secret put / wrangler.toml [vars])
 *   SETUP_CODE      secret. Lets the owner create their PIN the very first time.
 *   OWNER_NAME      var, e.g. "Woodliff". The owner account is created from this on first request.
 *   ALLOWED_ORIGINS var (optional), comma separated, e.g. "https://ericwoodliff54.github.io".
 */

const SESSION_DAYS = 30;
const UNLOCK_MS = 15 * 60 * 1000;
const LOCK_AFTER_FAILS = 5;
const LOCK_MS = 5 * 60 * 1000;
const PBKDF2_ITERATIONS = 100000;
const MAX_BODY = 4_000_000;
const MAX_AUDIT = 300;
const RANK = { member: 0, deptadmin: 1, admin: 2, owner: 3 };

/* ---------- small helpers ---------- */
const enc = new TextEncoder();
function hex(buf) { return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
function rand(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a); }
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function pbkdf2(pin, saltHex, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}
async function makePin(pin) { const salt = rand(16); return { salt, it: PBKDF2_ITERATIONS, hash: await pbkdf2(pin, salt, PBKDF2_ITERATIONS) }; }
async function checkPin(pin, rec) { if (!rec) return false; return safeEq(await pbkdf2(pin, rec.salt, rec.it || PBKDF2_ITERATIONS), rec.hash); }
function safeEq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
function normKey(s) { return String(s || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, ''); }
const validPin = (p) => typeof p === 'string' && /^\d{4,8}$/.test(p);
const ISO = /^\d{4}-\d{2}-\d{2}$/;
const isIso = (k) => ISO.test(k);
const isDow = (k) => /^d[0-6]$/.test(k);
const clip = (s, n) => String(s == null ? '' : s).slice(0, n);

class HttpError extends Error { constructor(status, code, message) { super(message || code); this.status = status; this.code = code; } }
const bad = (msg, code) => new HttpError(400, code || 'bad_request', msg);

/* ---------- CORS + routing (outer worker) ---------- */
const CORS = { 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization' };
function corsHeaders(request, env) {
  const h = new Headers(CORS);
  const list = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!list.length) { h.set('Access-Control-Allow-Origin', '*'); return h; }
  const origin = request.headers.get('Origin');
  h.set('Vary', 'Origin');
  if (origin && list.includes(origin)) h.set('Access-Control-Allow-Origin', origin);
  return h;
}

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const list = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
    const origin = request.headers.get('Origin');
    if (list.length && origin && !list.includes(origin)) return new Response(JSON.stringify({ error: 'origin_not_allowed' }), { status: 403, headers: cors });
    if (!env.ONETEAM) return new Response(JSON.stringify({ error: 'not_configured', message: 'Durable Object binding ONETEAM is missing.' }), { status: 500, headers: cors });
    const stub = env.ONETEAM.get(env.ONETEAM.idFromName('main'));
    const res = await stub.fetch(request);
    const out = new Response(res.body, res);
    cors.forEach((v, k) => out.headers.set(k, v));
    out.headers.set('Cache-Control', 'no-store');
    return out;
  },
};

/* ---------- the Durable Object ---------- */
export class OneTeam {
  constructor(state, env) { this.state = state; this.env = env; this.cache = null; }

  async load() {
    if (this.cache) return this.cache;
    const s = this.state.storage;
    const m = (await s.get('meta')) || { rev: 1, codes: {}, audit: [], joinCodes: {}, edits: { cells: {}, starts: {} }, layerNames: [] };
    const users = (await s.get('users')) || {};
    const layers = {};
    for (const d of m.layerNames || []) layers[d] = (await s.get('L:' + d)) || { entries: [], starts: [], ranges: [], weekly: false };
    this.cache = { meta: m, users, layers, dirty: new Set() };
    this.seedOwner();
    return this.cache;
  }
  seedOwner() {
    const c = this.cache, name = clip(this.env.OWNER_NAME || '', 40).trim();
    if (!name) return;
    if (Object.values(c.users).some((u) => u.role === 'owner')) return;
    const key = normKey(name);
    if (!key) return;
    const u = c.users[key] || (c.users[key] = { key, name, depts: [], created: Date.now() });
    u.role = 'owner'; u.adminDepts = [];
    c.dirty.add('users');
  }
  async save() {
    const c = this.cache, s = this.state.storage;
    if (c.dirty.has('users')) await s.put('users', c.users);
    for (const k of c.dirty) if (k.startsWith('L:')) await s.put(k, c.layers[k.slice(2)]);
    c.meta.layerNames = Object.keys(c.layers);
    c.meta.rev = (c.meta.rev || 1) + 1;
    await s.put('meta', c.meta);
    c.dirty.clear();
  }
  audit(by, what, m) {
    const a = this.cache.meta.audit; a.unshift({ t: Date.now(), by, what: clip(what, 200), m: m || {} });
    if (a.length > MAX_AUDIT) a.length = MAX_AUDIT;
  }

  async fetch(request) {
    try {
      const url = new URL(request.url), path = url.pathname.replace(/\/+$/, '') || '/';
      if (request.method === 'GET' && path === '/health') return json({ ok: true, name: 'One Team' });
      const c = await this.load();
      let body = {};
      if (request.method === 'POST') {
        const txt = await request.text();
        if (txt.length > MAX_BODY) throw new HttpError(413, 'too_large', 'That file is too large.');
        try { body = txt ? JSON.parse(txt) : {}; } catch (e) { throw bad('Invalid JSON'); }
      }
      const r = await this.route(request.method, path, url, body, request);
      return json(r);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.code, message: e.message }, e.status);
      console.error('worker error', e && e.stack || e);
      return json({ error: 'server_error', message: 'Something went wrong on the server.' }, 500);
    }
  }

  /* ---- auth plumbing ---- */
  async session(request) {
    const h = request.headers.get('Authorization') || '';
    const tok = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
    if (!tok) throw new HttpError(401, 'signed_out', 'Please sign in.');
    const id = 'S:' + (await sha256(tok));
    const sess = await this.state.storage.get(id);
    if (!sess || sess.exp < Date.now()) { if (sess) await this.state.storage.delete(id); throw new HttpError(401, 'signed_out', 'Please sign in again.'); }
    const user = this.cache.users[sess.key];
    if (!user) throw new HttpError(401, 'signed_out', 'Your account no longer exists.');
    return { id, sess, user };
  }
  async newSession(user) {
    const tok = rand(32);
    await this.state.storage.put('S:' + (await sha256(tok)), { key: user.key, exp: Date.now() + SESSION_DAYS * 86400000, unlockUntil: 0 });
    return tok;
  }
  scope(user) {
    if (user.role === 'owner' || user.role === 'admin') return { all: true, depts: [] };
    if (user.role === 'deptadmin') return { all: false, depts: user.adminDepts || [] };
    return null;
  }
  canDept(user, dept) { const s = this.scope(user); return !!s && (s.all || s.depts.includes(dept)); }
  canUser(actor, target) { // may this admin manage this person at all?
    if (target.role === 'owner' && actor.role !== 'owner') return false;
    if (RANK[target.role] >= RANK[actor.role] && actor.key !== target.key && actor.role !== 'owner') return false;
    const s = this.scope(actor); if (!s) return false;
    if (s.all) return true;
    return (target.depts || []).some((d) => s.depts.includes(d));
  }
  async admin(request) { // signed in, an admin, and unlocked
    const { id, sess, user } = await this.session(request);
    if (!this.scope(user)) throw new HttpError(403, 'forbidden', 'Admins only.');
    if (!(sess.unlockUntil > Date.now())) throw new HttpError(403, 'locked', 'Enter your PIN to unlock admin tools.');
    sess.unlockUntil = Date.now() + UNLOCK_MS; await this.state.storage.put(id, sess);
    return { user, sess };
  }
  async checkLock(user) {
    if (user.lockUntil && user.lockUntil > Date.now()) throw new HttpError(429, 'locked_out', 'Too many wrong PINs. Try again in ' + Math.ceil((user.lockUntil - Date.now()) / 60000) + ' min.');
  }
  async failPin(user) {
    user.fails = (user.fails || 0) + 1;
    if (user.fails >= LOCK_AFTER_FAILS) { user.fails = 0; user.lockUntil = Date.now() + LOCK_MS; }
    this.cache.dirty.add('users'); await this.state.storage.put('users', this.cache.users);
    throw new HttpError(401, 'wrong_pin', user.lockUntil > Date.now() ? 'Too many wrong PINs. Try again in 5 minutes.' : 'That PIN is not right.');
  }
  async okPin(user) { if (user.fails || user.lockUntil) { user.fails = 0; user.lockUntil = 0; await this.state.storage.put('users', this.cache.users); } }

  meOf(user, sess) {
    return { key: user.key, name: user.name, depts: user.depts || [], role: user.role || 'member', adminDepts: user.adminDepts || [], mustChange: !!user.mustChange, unlockUntil: sess ? (sess.unlockUntil || 0) : 0 };
  }
  stateFor(user, sess, since) {
    const c = this.cache, m = c.meta;
    if (since && +since === m.rev) return { unchanged: true, rev: m.rev, me: this.meOf(user, sess) };
    const sc = this.scope(user);
    const users = Object.values(c.users).map((u) => ({ key: u.key, name: u.name, depts: u.depts || [], hasPin: !!u.pin, ...(sc ? { role: u.role || 'member', adminDepts: u.adminDepts || [] } : {}) }));
    const joinCodes = {};
    if (sc) for (const d of Object.keys(m.joinCodes || {})) if (sc.all || sc.depts.includes(d)) joinCodes[d] = m.joinCodes[d];
    return { rev: m.rev, me: this.meOf(user, sess), users, layers: c.layers, edits: m.edits, codes: m.codes || {}, audit: m.audit.slice(0, 150), joinCodes };
  }

  /* ---- routes ---- */
  async route(method, path, url, body, request) {
    const c = this.cache;
    if (method === 'GET' && path === '/auth/lookup') {
      const q = normKey(url.searchParams.get('q') || '');
      if (q.length < 2) return { matches: [] };
      const matches = Object.values(c.users).filter((u) => u.key.includes(q)).slice(0, 8).map((u) => ({ key: u.key, name: u.name, depts: u.depts || [], claimed: !!u.pin }));
      return { matches };
    }
    if (method === 'POST' && path === '/auth/login') {
      const u = c.users[normKey(body.key)];
      if (!u || !u.pin) throw new HttpError(401, 'wrong_pin', 'That PIN is not right.');
      await this.checkLock(u);
      if (!validPin(String(body.pin || '')) || !(await checkPin(String(body.pin), u.pin))) await this.failPin(u);
      await this.okPin(u);
      return { token: await this.newSession(u), me: this.meOf(u, null) };
    }
    if (method === 'POST' && path === '/auth/claim') {
      const u = c.users[normKey(body.key)];
      if (!u) throw new HttpError(404, 'no_user', 'That name is not on the crew list.');
      if (u.pin) throw new HttpError(409, 'already_claimed', 'That name already has a PIN. Sign in instead, or ask an admin to reset it.');
      await this.checkLock(u);
      if (!validPin(String(body.pin || ''))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin');
      const code = String(body.code || '').trim();
      let ok = false;
      if (u.role === 'owner') ok = !!this.env.SETUP_CODE && safeEq(code, String(this.env.SETUP_CODE));
      else ok = (u.depts || []).some((d) => c.meta.joinCodes[d] && safeEq(code, c.meta.joinCodes[d]));
      if (!ok) { u.fails = (u.fails || 0) + 1; if (u.fails >= LOCK_AFTER_FAILS) { u.fails = 0; u.lockUntil = Date.now() + LOCK_MS; } await this.state.storage.put('users', c.users); throw new HttpError(401, 'bad_code', 'That join code is not right.'); }
      u.pin = await makePin(String(body.pin)); u.mustChange = false; u.fails = 0; u.lockUntil = 0;
      this.audit(u.name, u.name + ' joined', { key: u.key }); await this.save(); await this.state.storage.put('users', c.users);
      return { token: await this.newSession(u), me: this.meOf(u, null) };
    }
    // everything below needs a session
    const { id, sess, user } = await this.session(request);
    if (method === 'POST' && path === '/auth/logout') { await this.state.storage.delete(id); return { ok: true }; }
    if (method === 'GET' && path === '/state') return this.stateFor(user, sess, url.searchParams.get('since'));
    if (method === 'POST' && path === '/auth/unlock') {
      if (!this.scope(user)) throw new HttpError(403, 'forbidden', 'Admins only.');
      await this.checkLock(user);
      if (!(await checkPin(String(body.pin || ''), user.pin))) await this.failPin(user);
      await this.okPin(user);
      sess.unlockUntil = Date.now() + UNLOCK_MS; await this.state.storage.put(id, sess);
      return { ok: true, me: this.meOf(user, sess) };
    }
    if (method === 'POST' && path === '/auth/lock') { sess.unlockUntil = 0; await this.state.storage.put(id, sess); return { ok: true }; }
    if (method === 'POST' && path === '/auth/pin') {
      await this.checkLock(user);
      if (!(await checkPin(String(body.oldPin || ''), user.pin))) await this.failPin(user);
      if (!validPin(String(body.newPin || ''))) throw bad('New PIN must be 4 to 8 digits.', 'bad_pin');
      user.pin = await makePin(String(body.newPin)); user.mustChange = false;
      await this.state.storage.put('users', c.users);
      return { ok: true, me: this.meOf(user, sess) };
    }
    if (!path.startsWith('/admin/')) throw new HttpError(404, 'not_found', 'Unknown route.');
    if (method !== 'POST') throw new HttpError(405, 'method', 'POST only.');
    const adm = await this.admin(request);
    return this.adminRoute(path, body, adm.user);
  }

  /* ---- admin routes ---- */
  async adminRoute(path, b, actor) {
    const c = this.cache, m = c.meta, by = actor.name;
    const deptCheck = (d) => { if (!d || typeof d !== 'string' || d.length > 40) throw bad('Bad department.'); if (!this.canDept(actor, d)) throw new HttpError(403, 'forbidden', 'You are not an admin for ' + d + '.'); };

    if (path === '/admin/cell') {
      deptCheck(b.dept); const key = normKey(b.key), k = String(b.iso || '');
      if (!isIso(k)) throw bad('Bad date.');
      const u = c.users[key]; if (!u || !(u.depts || []).includes(b.dept)) throw bad('That person is not in ' + b.dept + '.');
      const ck = key + '|' + b.dept, E = m.edits.cells;
      if (b.text === null) { if (E[ck]) { delete E[ck][k]; if (!Object.keys(E[ck]).length) delete E[ck]; } this.audit(by, 'Reverted ' + u.name + ' (' + b.dept + ') ' + k, { dept: b.dept, key }); }
      else { (E[ck] = E[ck] || {})[k] = clip(b.text, 30); this.audit(by, 'Edited ' + u.name + ' (' + b.dept + ') ' + k + ' → ' + (clip(b.text, 30) || 'blank'), { dept: b.dept, key }); }
      await this.save(); return { ok: true };
    }
    if (path === '/admin/start') {
      deptCheck(b.dept);
      const days = Array.isArray(b.days) ? b.days.filter(isIso).slice(0, 62) : [];
      if (!days.length) throw bad('Bad date.');
      const S = (m.edits.starts[b.dept] = m.edits.starts[b.dept] || {});
      for (const d of days) { if (b.text === null) delete S[d]; else S[d] = clip(b.text, 12); }
      if (!Object.keys(S).length) delete m.edits.starts[b.dept];
      this.audit(by, 'Crew start ' + b.dept + ' ' + days[0] + (days.length > 1 ? ' (week)' : '') + ' → ' + (b.text === null ? 'reverted' : (clip(b.text, 12) || 'none')), { dept: b.dept });
      await this.save(); return { ok: true };
    }
    if (path === '/admin/import') {
      const depts = b.depts && typeof b.depts === 'object' ? b.depts : null;
      if (!depts) throw bad('Nothing to import.');
      const names = Object.keys(depts); if (!names.length || names.length > 12) throw bad('Nothing to import.');
      names.forEach(deptCheck);
      for (const d of names) {
        const g = depts[d];
        const entries = (Array.isArray(g.entries) ? g.entries : []).filter((e) => e && typeof e.person === 'string' && (isIso(e.k) || isDow(e.k))).map((e) => ({ person: clip(e.person, 40), k: e.k, text: clip(e.text, 30) }));
        const starts = (Array.isArray(g.starts) ? g.starts : []).filter((e) => e && (isIso(e.k) || isDow(e.k))).map((e) => ({ k: e.k, text: clip(e.text, 12) }));
        const people = (Array.isArray(g.people) ? g.people : []).map((p) => clip(p, 40).trim()).filter(Boolean).slice(0, 400);
        const ks = entries.concat(starts).map((e) => e.k).filter(isIso).sort();
        const min = ks[0] || null, max = ks[ks.length - 1] || null, weekly = entries.concat(starts).some((e) => isDow(e.k));
        const inNew = (k) => (isDow(k) ? weekly : !!min && k >= min && k <= max);
        const L = c.layers[d] || { entries: [], starts: [], ranges: [], weekly: false };
        L.entries = L.entries.filter((e) => !inNew(e.k)).concat(entries);
        L.starts = L.starts.filter((e) => !inNew(e.k)).concat(starts);
        if (min) L.ranges = (L.ranges || []).concat([[min, max]]); if (weekly) L.weekly = true;
        L.fileName = clip(g.fileName, 80); L.loadedAt = Date.now(); L.by = by;
        c.layers[d] = L; c.dirty.add('L:' + d);
        // manual edits inside the replaced range are superseded
        for (const ck of Object.keys(m.edits.cells)) { if (ck.slice(ck.indexOf('|') + 1) !== d) continue; for (const k of Object.keys(m.edits.cells[ck])) if (inNew(k)) delete m.edits.cells[ck][k]; if (!Object.keys(m.edits.cells[ck]).length) delete m.edits.cells[ck]; }
        const so = m.edits.starts[d]; if (so) { for (const k of Object.keys(so)) if (inNew(k)) delete so[k]; if (!Object.keys(so).length) delete m.edits.starts[d]; }
        // the department's crew list becomes the people in the file; everyone keeps their PIN and role
        const inFile = new Set();
        for (const nm of people.concat(entries.map((e) => e.person))) {
          const key = normKey(nm); if (!key) continue; inFile.add(key);
          const u = c.users[key] || (c.users[key] = { key, name: nm, depts: [], role: 'member', created: Date.now() });
          if (!u.depts.includes(d)) u.depts.push(d);
        }
        for (const u of Object.values(c.users)) if (u.depts.includes(d) && !inFile.has(u.key)) u.depts = u.depts.filter((x) => x !== d);
        if (!m.joinCodes[d]) m.joinCodes[d] = String(100000 + Math.floor(Math.random() * 900000));
        this.audit(by, 'Replaced ' + d + ' from ' + clip(g.fileName, 60), { depts: [d] });
      }
      c.dirty.add('users'); await this.save(); return { ok: true };
    }
    if (path === '/admin/deldept') {
      // Remove a whole department (its schedule, start times, edits and join code). People keep their accounts and PINs.
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can remove a department.');
      const d = b.dept;
      if (!d || typeof d !== 'string' || d.length > 40 || !(c.layers[d] || m.joinCodes[d] || Object.values(c.users).some((u) => (u.depts || []).includes(d)))) throw bad('That department does not exist.');
      delete c.layers[d];
      await this.state.storage.delete('L:' + d);
      delete m.joinCodes[d];
      delete m.edits.starts[d];
      for (const ck of Object.keys(m.edits.cells)) if (ck.slice(ck.indexOf('|') + 1) === d) delete m.edits.cells[ck];
      for (const u of Object.values(c.users)) { u.depts = (u.depts || []).filter((x) => x !== d); if (u.adminDepts) u.adminDepts = u.adminDepts.filter((x) => x !== d); }
      c.dirty.add('users');
      this.audit(by, 'Removed department ' + d, { all: true });
      await this.save(); return { ok: true };
    }
    if (path === '/admin/user') return this.userOp(b, actor);
    if (path === '/admin/joincode') {
      deptCheck(b.dept); m.joinCodes[b.dept] = String(100000 + Math.floor(Math.random() * 900000));
      this.audit(by, 'New join code for ' + b.dept, { dept: b.dept }); await this.save(); return { ok: true, code: m.joinCodes[b.dept] };
    }
    if (path === '/admin/codes') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can change shift codes.');
      const out = {}; const src = b.codes && typeof b.codes === 'object' ? b.codes : {};
      for (const k of Object.keys(src).slice(0, 60)) { const v = src[k] || {}; if (!['work', 'off', 'leave'].includes(v.type)) continue; out[clip(k, 14).toUpperCase()] = { type: v.type, label: clip(v.label, 60) }; }
      m.codes = out; this.audit(by, 'Updated shift codes', { all: true }); await this.save(); return { ok: true };
    }
    throw new HttpError(404, 'not_found', 'Unknown route.');
  }

  async userOp(b, actor) {
    const c = this.cache, m = c.meta, by = actor.name, sc = this.scope(actor);
    const op = b.op;
    if (op === 'add') {
      const name = clip(b.name, 40).trim(), key = normKey(name), dept = b.dept;
      if (!key) throw bad('Enter a name.');
      if (!this.canDept(actor, dept)) throw new HttpError(403, 'forbidden', 'You are not an admin for ' + dept + '.');
      if (!c.layers[dept] && !m.joinCodes[dept]) { c.layers[dept] = { entries: [], starts: [], ranges: [], weekly: false }; c.dirty.add('L:' + dept); }
      if (!m.joinCodes[dept]) m.joinCodes[dept] = String(100000 + Math.floor(Math.random() * 900000));
      const existing = c.users[key];
      if (existing && existing.depts.includes(dept)) throw bad(existing.name + ' is already in ' + dept + '.');
      if (existing && existing.depts.length && !this.canUser(actor, existing)) throw new HttpError(403, 'forbidden', 'You cannot change this person.');
      const u = existing || (c.users[key] = { key, name, depts: [], role: 'member', created: Date.now() });
      u.depts.push(dept);
      if (b.pin !== undefined && b.pin !== '') { if (!validPin(String(b.pin))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin'); u.pin = await makePin(String(b.pin)); u.mustChange = true; }
      this.audit(by, 'Added ' + u.name + ' to ' + dept, { dept, key }); c.dirty.add('users'); await this.save(); return { ok: true };
    }
    const u = c.users[normKey(b.key)];
    if (!u) throw bad('Unknown person.');
    if (!this.canUser(actor, u)) throw new HttpError(403, 'forbidden', 'You cannot change ' + u.name + '.');
    if (op === 'rename') {
      const nm = clip(b.name, 40).trim(); if (!nm) throw bad('Enter a name.');
      this.audit(by, 'Renamed ' + u.name + ' to ' + nm, { key: u.key, dept: u.depts[0] }); u.name = nm;
    } else if (op === 'remove') {
      if (u.role === 'owner') throw new HttpError(403, 'forbidden', 'The owner cannot be removed.');
      if (b.dept) { if (!this.canDept(actor, b.dept)) throw new HttpError(403, 'forbidden', 'Not your department.'); u.depts = u.depts.filter((d) => d !== b.dept); if (u.adminDepts) u.adminDepts = u.adminDepts.filter((d) => d !== b.dept); this.audit(by, 'Removed ' + u.name + ' from ' + b.dept, { dept: b.dept, key: u.key }); if (!u.depts.length && u.role === 'member') delete c.users[u.key]; }
      else { if (!sc.all) throw new HttpError(403, 'forbidden', 'Only all-department admins can delete an account.'); delete c.users[u.key]; this.audit(by, 'Deleted ' + u.name, {}); }
    } else if (op === 'setpin') {
      if (!validPin(String(b.pin || ''))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin');
      u.pin = await makePin(String(b.pin)); u.mustChange = true; u.fails = 0; u.lockUntil = 0;
      await this.invalidateSessions(u.key);
      this.audit(by, 'Set a temporary PIN for ' + u.name, { key: u.key, dept: u.depts[0] });
    } else if (op === 'clearpin') {
      u.pin = null; u.mustChange = false; await this.invalidateSessions(u.key);
      this.audit(by, 'Cleared PIN for ' + u.name + ' (they rejoin with the join code)', { key: u.key, dept: u.depts[0] });
    } else if (op === 'role') {
      const role = b.role;
      if (!['member', 'deptadmin', 'admin'].includes(role)) throw bad('Bad role.');
      if (u.role === 'owner') throw new HttpError(403, 'forbidden', 'The owner’s role cannot change.');
      if (actor.role !== 'owner' && (role === 'admin' || u.role === 'admin')) throw new HttpError(403, 'forbidden', 'Only the owner can add or remove administrators.');
      if (role === 'deptadmin') {
        const ds = (Array.isArray(b.depts) ? b.depts : []).filter((d) => typeof d === 'string' && this.canDept(actor, d));
        if (!ds.length) throw bad('Pick at least one department.');
        u.adminDepts = ds;
      } else u.adminDepts = [];
      u.role = role;
      this.audit(by, u.name + ' is now ' + (role === 'member' ? 'a regular member' : role === 'admin' ? 'an administrator' : 'a department admin (' + u.adminDepts.join(', ') + ')'), { key: u.key });
      await this.invalidateSessions(u.key, true);
    } else throw bad('Unknown action.');
    c.dirty.add('users'); await this.save(); return { ok: true };
  }
  async invalidateSessions(key, onlyUnlock) {
    const all = await this.state.storage.list({ prefix: 'S:' });
    for (const [k, v] of all) if (v.key === key) { if (onlyUnlock) { v.unlockUntil = 0; await this.state.storage.put(k, v); } else await this.state.storage.delete(k); }
  }
}

function json(obj, status) { return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json' } }); }
