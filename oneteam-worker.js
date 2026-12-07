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
const MAX_HISTORY = 200, MAX_FEED = 4000, MAX_LIST = 400, FEED_DAYS = 45;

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

function lev(a, b) {
  const m = a.length, n = b.length; if (!m) return n; if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) { const cur = [i]; for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = cur; }
  return prev[n];
}
function nameClose(a, b) { const x = normKey(a), y = normKey(b); if (!x || !y || x === y) return false; const d = lev(x, y); return d <= (Math.min(x.length, y.length) <= 4 ? 1 : 2) || d / Math.max(x.length, y.length) <= 0.25; }
const todayUtc = (off) => new Date(Date.now() + (off || 0) * 86400000).toISOString().slice(0, 10);

function joinCode() { const a = new Uint32Array(1); crypto.getRandomValues(a); return String(100000 + (a[0] % 900000)); }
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
    m.deptMeta = m.deptMeta || {}; m.history = m.history || [];
    const feed = (await s.get('F')) || [];
    const dirty = new Set(), self = this, origAdd = dirty.add.bind(dirty);
    this.lvEpoch = rand(4); this.lv = new Map(); // a new epoch after every restart, so a client never trusts a layer version from before it
    dirty.add = (k) => { if (typeof k === 'string' && k.startsWith('L:')) { const d = k.slice(2); self.lv.set(d, (self.lv.get(d) || 0) + 1); } return origAdd(k); };
    this.cache = { meta: m, users, layers, feed, dirty };
    this.seedOwner();
    this.normalizeRoles();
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
  normalizeRoles() {
    for (const u of Object.values(this.cache.users)) if (u.role === 'deptadmin') { u.role = 'admin'; u.adminDepts = []; this.cache.dirty.add('users'); }
  }
  /* A person's key is permanent. Their name is the label used on the Excel sheets and can change. */
  lmap() { const m = new Map(); for (const u of Object.values(this.cache.users)) { const k = normKey(u.name); if (k && !m.has(k)) m.set(k, u.key); } return m; }
  uniqueKey(name) { const c = this.cache, b = normKey(name) || 'p'; let k = b, i = 2; while (c.users[k]) k = b + (i++); return k; }
  newUser(name) { const key = this.uniqueKey(name), u = { key, name, depts: [], role: 'member', created: Date.now() }; this.cache.users[key] = u; this.cache.dirty.add('users'); return u; }
  async save() {
    const c = this.cache, s = this.state.storage;
    if (c.dirty.has('users')) await s.put('users', c.users);
    if (c.dirty.has('F')) await s.put('F', c.feed);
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
    if (user.role === 'owner' || user.role === 'admin' || user.role === 'deptadmin') return { all: true, depts: [] };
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
  async loadVac() { if (!this.vac) this.vac = (await this.state.storage.get('VAC')) || { items: [], ver: 0 }; return this.vac; }
  layerVer(d) { return this.lvEpoch + '.' + (this.lv.get(d) || 0); }
  stateFor(user, sess, since, lvParam) {
    const c = this.cache, m = c.meta;
    if (since && +since === m.rev) return { unchanged: true, rev: m.rev, me: this.meOf(user, sess) };
    const sc = this.scope(user);
    const users = Object.values(c.users).map((u) => ({ key: u.key, name: u.name, depts: u.depts || [], hasPin: !!u.pin, ...(sc ? { role: u.role || 'member', adminDepts: u.adminDepts || [], invite: u.invite && u.invite.exp > Date.now() && this.canUser(user, u) ? { code: u.invite.code, exp: u.invite.exp } : null } : {}) }));
    const joinCodes = {};
    if (sc) for (const d of Object.keys(m.joinCodes || {})) if (sc.all || sc.depts.includes(d)) joinCodes[d] = m.joinCodes[d];
    const hist = sc ? m.history.filter((h) => sc.all || sc.depts.includes(h.dept)).slice(0, 80) : [];
    let have = null; if (lvParam) { try { have = JSON.parse(lvParam); } catch (e) { have = null; } if (!have || typeof have !== 'object') have = null; }
    const layerVers = {}, layers = {}; // the layers are most of the payload, so a client that already has a department's current version is not sent it again
    for (const d of Object.keys(c.layers)) { layerVers[d] = this.layerVer(d); if (!have || have[d] !== layerVers[d]) layers[d] = c.layers[d]; }
    return { rev: m.rev, me: this.meOf(user, sess), users, layers, layerVers, edits: m.edits, codes: m.codes || {}, audit: m.audit.slice(0, 150), joinCodes, hist, openJoin: !!m.openJoin, order: m.order || {}, notes: m.notes || {} };
  }

  /* ---- routes ---- */
  async route(method, path, url, body, request) {
    const c = this.cache;
    if (method === 'GET' && path === '/auth/lookup') {
      const q = normKey(url.searchParams.get('q') || '');
      if (q.length < 2) return { matches: [] };
      const matches = Object.values(c.users).filter((u) => (normKey(u.name).includes(q) || u.key.includes(q)) && (c.meta.openJoin || u.pin || u.role === 'owner')).slice(0, 8).map((u) => ({ key: u.key, name: u.name, depts: u.depts || [], claimed: !!u.pin }));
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
      if (!c.meta.openJoin && u.role !== 'owner') throw new HttpError(403, 'invite_only', 'Joining needs an invite from your admin. Ask them to send you your link.');
      if (u.pin) throw new HttpError(409, 'already_claimed', 'That name already has a PIN. Sign in instead, or ask an admin to reset it.');
      await this.checkLock(u);
      if (!validPin(String(body.pin || ''))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin');
      const code = String(body.code || '').trim();
      let ok = false;
      if (u.role === 'owner' && this.env.SETUP_CODE && safeEq(code, String(this.env.SETUP_CODE))) ok = true;
      if (!ok) ok = (u.depts || []).some((d) => c.meta.joinCodes[d] && safeEq(code, c.meta.joinCodes[d]));
      if (!ok) { u.fails = (u.fails || 0) + 1; if (u.fails >= LOCK_AFTER_FAILS) { u.fails = 0; u.lockUntil = Date.now() + LOCK_MS; } await this.state.storage.put('users', c.users); throw new HttpError(401, 'bad_code', 'That join code is not right.'); }
      u.pin = await makePin(String(body.pin)); u.mustChange = false; u.fails = 0; u.lockUntil = 0;
      this.audit(u.name, u.name + ' joined', { key: u.key }); await this.save(); await this.state.storage.put('users', c.users);
      return { token: await this.newSession(u), me: this.meOf(u, null) };
    }
    if (method === 'GET' && path === '/auth/invite') {
      const u = this.findInvite(url.searchParams.get('code'), request);
      return { ok: true, name: u.name, depts: u.depts || [] };
    }
    if (method === 'POST' && path === '/auth/redeem') {
      const u = this.findInvite(body.code, request);
      if (!validPin(String(body.pin || ''))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin');
      u.pin = await makePin(String(body.pin)); u.mustChange = false; u.fails = 0; u.lockUntil = 0; u.invite = null;
      this.audit(u.name, u.name + ' joined from an invite', { key: u.key }); await this.save(); await this.state.storage.put('users', c.users);
      return { token: await this.newSession(u), me: this.meOf(u, null) };
    }
    // everything below needs a session
    const { id, sess, user } = await this.session(request);
    if (method === 'POST' && path === '/auth/logout') { await this.state.storage.delete(id); return { ok: true }; }
    if (method === 'GET' && path === '/vacation') { const V = await this.loadVac(); return { items: V.items, ver: V.ver }; } // the vacation board: every signed-in person can read it
    if (method === 'GET' && path === '/state') return this.stateFor(user, sess, url.searchParams.get('since'), url.searchParams.get('lv'));
    if (method === 'GET' && path === '/feed') { const cut = Date.now() - FEED_DAYS * 86400000; return { items: c.feed.filter((f) => f.pk === user.key && f.t > cut).slice(0, 200).map((f) => ({ t: f.t, dept: f.dept, k: f.k, o: f.o, n: f.n, by: f.by })) }; }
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
      const u = c.users[key]; if (!u || !((u.depts || []).includes(b.dept) || (b.visit === true && (u.depts || []).length))) throw bad('That person is not in ' + b.dept + '.');
      const ck = key + '|' + b.dept, E = m.edits.cells;
      const oldT = this.effectiveCell(b.dept, key, k);
      if (b.text === null) { if (E[ck]) { delete E[ck][k]; if (!Object.keys(E[ck]).length) delete E[ck]; } this.audit(by, 'Reverted ' + u.name + ' (' + b.dept + ') ' + k, { dept: b.dept, key }); }
      else { (E[ck] = E[ck] || {})[k] = clip(b.text, 30); this.audit(by, 'Edited ' + u.name + ' (' + b.dept + ') ' + k + ' → ' + (clip(b.text, 30) || 'blank'), { dept: b.dept, key }); }
      const newT = b.text === null ? this.effectiveCell(b.dept, key, k) : clip(b.text, 30);
      if (oldT !== newT) this.addFeed([{ t: Date.now(), dept: b.dept, pk: key, name: u.name, k, o: oldT, n: newT, by }]);
      this.bump(b.dept, by);
      await this.save(); return { ok: true };
    }
    if (path === '/admin/start') {
      deptCheck(b.dept);
      const days = Array.isArray(b.days) ? b.days.filter(isIso).slice(0, 62) : [];
      if (!days.length) throw bad('Bad date.');
      const S = (m.edits.starts[b.dept] = m.edits.starts[b.dept] || {});
      const kind = b.kind === 'event' ? 'event' : b.kind === 'adv' ? 'adv' : (b.mech || b.kind === 'mech') ? 'mech' : 'crew', pre = kind === 'event' ? 'e' : kind === 'mech' ? 'm' : kind === 'adv' ? 'a' : '', lim = kind === 'event' ? 100 : 12;
      for (const d of days) { if (b.text === null) delete S[pre + d]; else S[pre + d] = clip(b.text, lim); }
      if (!Object.keys(S).length) delete m.edits.starts[b.dept];
      this.audit(by, (kind === 'event' ? 'Event ' : kind === 'mech' ? 'Mech start ' : kind === 'adv' ? 'Adv start ' : 'Crew start ') + b.dept + ' ' + days[0] + (days.length > 1 ? ' (week)' : '') + ' → ' + (b.text === null ? 'reverted' : (clip(b.text, lim) || 'none')), { dept: b.dept });
      this.bump(b.dept, by);
      await this.save(); return { ok: true };
    }
    if (path === '/admin/import') {
      const depts = b.depts && typeof b.depts === 'object' ? b.depts : null;
      if (!depts) throw bad('Nothing to import.');
      const names = Object.keys(depts); if (!names.length || names.length > 12) throw bad('Nothing to import.');
      names.forEach(deptCheck);
      const clean = {}; for (const d of names) clean[d] = this.cleanImport(depts[d]);
      const rn = (d) => this.validRenames(actor, d, (b.renames || {})[d]);
      if (b.dryRun) { const out = {}; for (const d of names) out[d] = this.diffImport(d, clean[d], rn(d)); return { ok: true, preview: out }; }
      if (b.expect) for (const d of names) {
        const dm = m.deptMeta[d] || {};
        if ((b.expect[d] || 0) !== (dm.ver || 0)) throw new HttpError(409, 'conflict', d + ' was changed by ' + (dm.by || 'someone else') + ' after you opened this file. Nothing was imported. Review the changes again.');
      }
      for (const d of names) await this.applyImport(d, clean[d], rn(d), actor);
      c.dirty.add('users'); await this.save(); return { ok: true };
    }
    if (path === '/admin/history') {
      const h = m.history.find((x) => x.id === b.id); if (!h) throw bad('That import is no longer available.');
      deptCheck(h.dept);
      const rec = await this.state.storage.get('H:' + h.id);
      return { ok: true, entry: h, changes: rec ? rec.changes : [], renames: rec ? rec.renames : [] };
    }
    if (path === '/admin/vac') {
      const V = await this.loadVac(), CODE = /^[A-Z0-9][A-Z0-9\/.\- ]{0,11}$/;
      const mk = (it, id) => {
        const dept = clip(String(it.dept || ''), 40); deptCheck(dept);
        const name = clip(String(it.name || '').trim(), 60); if (!name) throw bad('Enter a name.');
        if (!isIso(it.start) || !isIso(it.end) || it.end < it.start) throw bad('Check the dates.');
        if ((Date.parse(it.end) - Date.parse(it.start)) / 86400000 > 366) throw bad('A vacation can be at most a year long.');
        const code = clip(String(it.code || 'V').trim().toUpperCase(), 12) || 'V'; if (!CODE.test(code)) throw bad('Bad code.');
        return { id: id || rand(6), dept, name, key: normKey(name), start: it.start, end: it.end, code, requested: clip(String(it.requested || ''), 16), rank: Math.max(0, Math.min(99, parseInt(it.rank, 10) || 0)), ord: Math.max(0, Math.min(999, parseInt(it.ord, 10) || 0)), note: clip(String(it.note || ''), 120) };
      };
      if (b.op === 'save') {
        const idx = b.item && b.item.id ? V.items.findIndex((x) => x.id === b.item.id) : -1;
        if (idx >= 0) deptCheck(V.items[idx].dept); // you may only change entries in your own departments
        const it = mk(b.item || {}, idx >= 0 ? V.items[idx].id : null);
        if (idx >= 0) V.items[idx] = it; else { if (V.items.length >= 8000) throw bad('The vacation board is full.'); V.items.push(it); }
        this.audit(by, 'Vacation: ' + (idx >= 0 ? 'changed ' : 'added ') + it.name + ' ' + it.code + ' ' + it.start + (it.end !== it.start ? ' to ' + it.end : ''), { dept: it.dept });
      } else if (b.op === 'del') {
        const idx = V.items.findIndex((x) => x.id === b.id); if (idx < 0) throw bad('That entry is already gone.');
        deptCheck(V.items[idx].dept); const gone = V.items.splice(idx, 1)[0];
        this.audit(by, 'Vacation: removed ' + gone.name + ' ' + gone.code + ' ' + gone.start, { dept: gone.dept });
      } else if (b.op === 'import') {
        const sc = b.scope || {}, depts = Array.isArray(sc.depts) ? sc.depts.map((d) => clip(String(d), 40)) : [], list = Array.isArray(b.items) ? b.items : [];
        if (!depts.length || !isIso(sc.from) || !isIso(sc.to) || list.length > 6000) throw bad('Bad import.');
        depts.forEach(deptCheck);
        const fresh = list.map((it) => { if (!depts.includes(String(it.dept))) throw bad('An entry is outside the departments you picked.'); return mk(it, null); });
        const before = V.items.length;
        V.items = V.items.filter((x) => !(depts.includes(x.dept) && x.end >= sc.from && x.start <= sc.to)).concat(fresh);
        if (V.items.length > 8000) throw bad('The vacation board is full.');
        this.audit(by, 'Vacation: imported ' + fresh.length + ' entries for ' + depts.join(', ') + ' (' + sc.from + ' to ' + sc.to + ', replaced ' + (before - (V.items.length - fresh.length)) + ')', { dept: depts[0] });
      } else throw bad('Unknown action.');
      V.ver = (V.ver || 0) + 1; await this.state.storage.put('VAC', V); await this.save();
      return { ok: true, items: V.items, ver: V.ver };
    }
    if (path === '/admin/note') {
      if (!this.scope(actor)) throw new HttpError(403, 'forbidden', 'Only admins can write notes.');
      if (!isIso(b.iso)) throw bad('Bad date.');
      const dept = clip(String(b.dept || ''), 40); if (!dept || !(c.layers[dept] || m.joinCodes[dept] || Object.values(c.users).some((u) => (u.depts || []).includes(dept)))) throw bad('Pick a department.');
      if (!this.canDept(actor, dept)) throw new HttpError(403, 'forbidden', 'You are not an admin for ' + dept + '.');
      const nk = b.iso + '|' + dept;
      m.notes = m.notes || {}; const list = m.notes[nk] || [];
      if (b.del) { const i = list.findIndex((n) => n.id === b.id); if (i < 0) throw bad('That note no longer exists.'); list.splice(i, 1); this.audit(by, 'Removed a ' + dept + ' note for ' + b.iso, { dept }); }
      else {
        const text = clip(String(b.text || ''), 1000).trim(); if (!text) throw bad('Write something first.');
        if (list.length >= 20) throw bad('That day already has 20 notes.');
        list.push({ id: Date.now().toString(36) + rand(3), text, by, t: Date.now() }); this.audit(by, 'Added a ' + dept + ' note for ' + b.iso + ': ' + clip(text, 60), { dept });
      }
      if (list.length) m.notes[nk] = list; else delete m.notes[nk];
      const cut = todayUtc(-400); for (const k of Object.keys(m.notes)) if (k.slice(0, 10) < cut || k.indexOf('|') < 0) delete m.notes[k];
      await this.save(); return { ok: true };
    }
    if (path === '/admin/order') {
      deptCheck(b.dept);
      const ks = Array.isArray(b.keys) ? b.keys.filter((k) => typeof k === 'string' && c.users[k] && (c.users[k].depts || []).includes(b.dept)) : [];
      m.order = m.order || {}; m.order[b.dept] = [...new Set(ks)].slice(0, 500);
      this.bump(b.dept, by); this.audit(by, 'Changed the crew order for ' + b.dept, { depts: [b.dept] });
      await this.save(); return { ok: true };
    }
    if (path === '/admin/deldept') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can remove a department.');
      const d = String(b.dept || ''); if (!d || d.length > 40 || !c.layers[d] && !Object.values(c.users).some((u) => (u.depts || []).includes(d))) throw bad('No such department.');
      delete c.layers[d]; await this.state.storage.delete('L:' + d); c.dirty.delete('L:' + d);
      delete m.deptMeta[d]; delete m.joinCodes[d]; if (m.order) delete m.order[d]; if (m.edits.starts) delete m.edits.starts[d];
      for (const ck of Object.keys(m.edits.cells)) if (ck.slice(ck.indexOf('|') + 1) === d) delete m.edits.cells[ck];
      for (const k of Object.keys(m.notes || {})) if (k.slice(k.indexOf('|') + 1) === d) delete m.notes[k];
      let gone = 0;
      for (const u of Object.values(c.users)) {
        if (!(u.depts || []).includes(d)) { if (u.adminDepts) u.adminDepts = u.adminDepts.filter((x) => x !== d); continue; }
        u.depts = u.depts.filter((x) => x !== d); if (u.adminDepts) u.adminDepts = u.adminDepts.filter((x) => x !== d);
        if (!u.depts.length && !u.pin && (u.role || 'member') === 'member') { delete c.users[u.key]; gone++; } // accounts nobody ever signed in to
      }
      c.dirty.add('users'); this.audit(by, 'Removed the department ' + d + (gone ? ' (' + gone + ' unused accounts deleted)' : ''), { depts: [d] });
      await this.save(); return { ok: true };
    }
    if (path === '/admin/adddept') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can add a department.');
      const n = clip(String(b.name || ''), 40).trim();
      if (!n || n.includes('|')) throw bad('Enter a department name (no | character).');
      const all = new Set([...Object.keys(c.layers), ...Object.keys(m.joinCodes || {}), ...Object.values(c.users).flatMap((u) => u.depts || [])]);
      if ([...all].some((x) => normKey(x) === normKey(n))) throw bad('There is already a department called ' + n + '.');
      c.layers[n] = { entries: [], starts: [], ranges: [], weekly: false }; c.dirty.add('L:' + n);
      m.joinCodes[n] = joinCode(); this.bump(n, by);
      this.audit(by, 'Added the department ' + n, { depts: [n] }); await this.save(); return { ok: true };
    }
    if (path === '/admin/renamedept') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can rename a department.');
      const d = String(b.dept || ''), n = clip(String(b.name || ''), 40).trim();
      if (!d || !(c.layers[d] || m.joinCodes[d] || Object.values(c.users).some((u) => (u.depts || []).includes(d)))) throw bad('No such department.');
      if (!n || n.includes('|')) throw bad('Enter a department name (no | character).');
      if (n === d) return { ok: true };
      const all = new Set([...Object.keys(c.layers), ...Object.keys(m.joinCodes || {}), ...Object.values(c.users).flatMap((u) => u.depts || [])]);
      all.delete(d);
      if ([...all].some((x) => normKey(x) === normKey(n))) throw bad('There is already a department called ' + n + '.');
      if (c.layers[d]) { c.layers[n] = c.layers[d]; delete c.layers[d]; await this.state.storage.delete('L:' + d); c.dirty.delete('L:' + d); c.dirty.add('L:' + n); }
      else { c.layers[n] = { entries: [], starts: [], ranges: [], weekly: false }; c.dirty.add('L:' + n); }
      const mv = (o) => { if (o && Object.prototype.hasOwnProperty.call(o, d)) { o[n] = o[d]; delete o[d]; } };
      mv(m.deptMeta); mv(m.joinCodes); mv(m.order); mv(m.edits.starts);
      if (!m.joinCodes[n]) m.joinCodes[n] = joinCode();
      const rekey = (o) => { for (const k of Object.keys(o || {})) { const i = k.indexOf('|'); if (i >= 0 && k.slice(i + 1) === d) { o[k.slice(0, i + 1) + n] = o[k]; delete o[k]; } } };
      rekey(m.edits.cells); rekey(m.notes);
      for (const u of Object.values(c.users)) {
        if ((u.depts || []).includes(d)) u.depts = u.depts.map((x) => (x === d ? n : x));
        if ((u.adminDepts || []).includes(d)) u.adminDepts = u.adminDepts.map((x) => (x === d ? n : x));
      }
      c.dirty.add('users');
      for (const f of c.feed) if (f.dept === d) { f.dept = n; c.dirty.add('F'); }
      const V = await this.loadVac(); let vc = 0; for (const it of V.items) if (it.dept === d) { it.dept = n; vc++; }
      if (vc) { V.ver = (V.ver || 0) + 1; await this.state.storage.put('VAC', V); }
      for (const h of m.history || []) if (h.dept === d) { h.dept = n; const rec = await this.state.storage.get('H:' + h.id); if (rec && rec.dept === d) { rec.dept = n; await this.state.storage.put('H:' + h.id, rec); } }
      this.bump(n, by); this.audit(by, 'Renamed the department ' + d + ' to ' + n, { depts: [n] });
      await this.save(); return { ok: true };
    }
    if (path === '/admin/roster') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can replace the crew list.');
      const src = b.depts && typeof b.depts === 'object' ? b.depts : {};
      const dn = Object.keys(src); if (!dn.length || dn.length > 20) throw bad('No departments in the crew list.');
      const want = new Map();
      for (const d of dn) {
        if (!d || d.length > 40 || !Array.isArray(src[d]) || src[d].length > 400) throw bad('Bad crew list for ' + d + '.');
        for (const raw of src[d]) { const n = clip(String(raw), 40).trim(), k = normKey(n); if (!k) continue; const w = want.get(k) || { name: n, depts: [] }; if (!w.depts.includes(d)) w.depts.push(d); want.set(k, w); }
      }
      const adm = []; const warnings = [];
      for (const raw of (Array.isArray(b.admins) ? b.admins : []).slice(0, 100)) { const k = normKey(clip(String(raw), 40)); if (!k) continue; if (!want.has(k)) { warnings.push(clip(String(raw), 40) + ' is listed as an administrator but is not on any department list, so was skipped.'); continue; } if (!adm.includes(k)) adm.push(k); }
      const allAdm = []; for (const raw of (Array.isArray(b.allAdmins) ? b.allAdmins : []).slice(0, 50)) { const k = normKey(clip(String(raw), 40)); if (!k) continue; if (!want.has(k)) { warnings.push(clip(String(raw), 40) + ' is listed as an all-department administrator but is not on any department list, so was skipped.'); continue; } if (!allAdm.includes(k) && !adm.includes(k)) allAdm.push(k); }
      const lm = this.lmap(), keep = [], add = [], remove = [];
      for (const [k, w] of want) { const uk = lm.get(k); if (uk && c.users[uk]) keep.push({ key: uk, k, w }); else add.push({ k, w }); }
      const keptKeys = new Set(keep.map((x) => x.key));
      for (const u of Object.values(c.users)) if (!keptKeys.has(u.key) && u.role !== 'owner') remove.push(u);
      const owner = Object.values(c.users).find((u) => u.role === 'owner');
      if (owner && !keptKeys.has(owner.key)) warnings.push('The owner (' + owner.name + ') is not on any list; the owner account is kept without a department.');
      const perDept = {};
      for (const d of dn) { const names = [...want.values()].filter((w) => w.depts.includes(d)).map((w) => w.name); const before = Object.values(c.users).filter((u) => (u.depts || []).includes(d)); const wk = new Set(names.map(normKey)); perDept[d] = { total: names.length, added: names.filter((n) => !lm.get(normKey(n))).length, removed: before.filter((u) => !wk.has(normKey(u.name))).length }; }
      const multi = [...want.values()].filter((w) => w.depts.length > 1).map((w) => w.name + ' (' + w.depts.join(' + ') + ')');
      const adminList = adm.concat(allAdm).map((k) => want.get(k).name), allAdminList = allAdm.map((k) => want.get(k).name);
      const plan = { perDept, keep: keep.length, add: add.length, remove: remove.map((u) => u.name), admins: adminList, allAdmins: allAdminList, multi, warnings };
      if (b.dryRun) return { ok: true, plan };
      const snapUsers = JSON.parse(JSON.stringify(c.users)), snapLayers = {};
      for (const d of Object.keys(c.layers)) snapLayers[d] = JSON.parse(JSON.stringify(c.layers[d]));
      const snapOrder = JSON.parse(JSON.stringify(m.order || {})); const snapMem = { cells: JSON.parse(JSON.stringify(m.edits.cells)), starts: JSON.parse(JSON.stringify(m.edits.starts)) };
      const gone = new Set(); const dropFrom = {}; // dept -> Set(label keys no longer there)
      for (const u of Object.values(c.users)) for (const d of u.depts || []) { const w = want.get(normKey(u.name)); if (!w || !w.depts.includes(d)) (dropFrom[d] = dropFrom[d] || new Set()).add(normKey(u.name)); }
      for (const u of remove) { gone.add(u.key); await this.invalidateSessions(u.key); delete c.users[u.key]; }
      for (const x of keep) { const u = c.users[x.key]; u.depts = x.w.depts.slice(); u.name = u.name || x.w.name; }
      const lm2 = this.lmap();
      for (const x of add) { const u = this.newUser(x.w.name); u.depts = x.w.depts.slice(); lm2.set(x.k, u.key); }
      if (owner && !keptKeys.has(owner.key)) owner.depts = [];
      for (const u of Object.values(c.users)) { if (u.role === 'owner') continue; if (u.role !== 'member') { u.role = 'member'; u.adminDepts = []; } }
      for (const k of adm) { const u = c.users[lm2.get(k)]; if (!u || u.role === 'owner') continue; u.role = 'admin'; u.adminDepts = []; await this.invalidateSessions(u.key, true); }
      for (const k of allAdm) { const u = c.users[lm2.get(k)]; if (!u || u.role === 'owner') continue; u.role = 'admin'; u.adminDepts = []; await this.invalidateSessions(u.key, true); }
      for (const d of Object.keys(c.layers)) {
        const L = c.layers[d], dr = dropFrom[d]; if (!dr || !dr.size) continue;
        L.entries = (L.entries || []).filter((e) => !dr.has(normKey(e.person || '')));
        L.starts = (L.starts || []).filter((e) => !dr.has(normKey(e.person || '')));
        c.dirty.add('L:' + d);
      }
      m.order = m.order || {}; { const lmo = this.lmap(); for (const d of dn) m.order[d] = [...new Set(src[d].map((n) => lmo.get(normKey(String(n)))).filter(Boolean))]; }
      for (const d of dn) if (!m.joinCodes[d]) m.joinCodes[d] = joinCode();
      for (const d of Object.keys(c.layers)) this.bump(d, by);
      const id = Date.now().toString(36) + rand(3);
      await this.saveHistory({ id, dept: 'All departments', t: Date.now(), by, kind: 'roster', file: 'Crew list replaced', summary: { changed: 0, added: add.length, removed: remove.length, renamed: 0, starts: 0 } }, { id, dept: 'All departments', roster: { users: snapUsers, layers: snapLayers, order: snapOrder, edits: snapMem, joinCodes: JSON.parse(JSON.stringify(m.joinCodes)) }, changes: [], renames: [] });
      this.audit(by, 'Replaced the crew list: ' + keep.length + ' kept, ' + add.length + ' added, ' + remove.length + ' removed; ' + adminList.length + ' administrators', {});
      c.dirty.add('users'); await this.save(); return { ok: true, plan };
    }
    if (path === '/admin/rollback') {
      const h = m.history.find((x) => x.id === b.id); if (!h) throw bad('That import is no longer available.');
      if (h.kind === 'roster') {
        if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can undo a crew list change.');
        const rr = await this.state.storage.get('H:' + h.id); if (!rr || !rr.roster) throw bad('That change cannot be undone.');
        if (!b.confirm) return { ok: true, later: m.history.filter((x) => x.t > h.t).length, entry: h };
        const cur = JSON.parse(JSON.stringify(c.users));
        for (const k of Object.keys(c.users)) delete c.users[k];
        Object.assign(c.users, rr.roster.users);
        for (const d of Object.keys(rr.roster.layers)) { c.layers[d] = rr.roster.layers[d]; c.dirty.add('L:' + d); this.bump(d, by); }
        const curOrder = JSON.parse(JSON.stringify(m.order || {})); m.order = rr.roster.order || {};
        m.edits.cells = rr.roster.edits.cells; m.edits.starts = rr.roster.edits.starts;
        const sess = await this.state.storage.list({ prefix: 'S:' });
        for (const [k, v] of sess) if (!c.users[v.key]) await this.state.storage.delete(k);
        const nid = Date.now().toString(36) + rand(3);
        await this.saveHistory({ id: nid, dept: 'All departments', t: Date.now(), by, kind: 'rollback', file: 'Undo of crew list change', summary: { changed: 0, added: 0, removed: 0, renamed: 0, starts: 0 } }, { id: nid, dept: 'All departments', roster: { users: cur, layers: rr.roster.layers, order: curOrder, edits: rr.roster.edits, joinCodes: rr.roster.joinCodes }, changes: [], renames: [] });
        this.audit(by, 'Undid the crew list replacement', {});
        c.dirty.add('users'); await this.save(); return { ok: true };
      }
      deptCheck(h.dept);
      const rec = await this.state.storage.get('H:' + h.id); if (!rec || !rec.snap) throw bad('That import cannot be undone.');
      const later = m.history.filter((x) => x.dept === h.dept && x.t > h.t).length + m.audit.filter((a) => a.t > h.t && !/^(Replaced|Undid|Vacation)/.test(a.what || '') && a.m && (a.m.dept === h.dept || (a.m.depts || []).includes(h.dept))).length; // later imports plus manual edits
      if (!b.confirm) return { ok: true, later, entry: h };
      await this.restoreSnapshot(h.dept, rec, actor);
      c.dirty.add('users'); await this.save(); return { ok: true };
    }
    if (path === '/admin/user') return this.userOp(b, actor);
    if (path === '/admin/invite') {
      const u = c.users[normKey(b.key)]; if (!u) throw bad('Unknown person.');
      if (!this.canUser(actor, u)) throw new HttpError(403, 'forbidden', 'You cannot invite ' + u.name + '.');
      const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789', r = new Uint8Array(10); crypto.getRandomValues(r);
      u.invite = { code: Array.from(r, (x) => A[x % A.length]).join(''), exp: Date.now() + 14 * 86400000, by };
      this.audit(by, 'Made an invite link for ' + u.name, { key: u.key, dept: (u.depts || [])[0] }); c.dirty.add('users'); await this.save();
      return { ok: true, code: u.invite.code, exp: u.invite.exp };
    }
    if (path === '/admin/openjoin') {
      if (!this.scope(actor).all) throw new HttpError(403, 'forbidden', 'Only all-department admins can change this.');
      m.openJoin = !!b.on; this.audit(by, m.openJoin ? 'Turned on joining by name and join code' : 'Turned off joining by name (invite links only)', { all: true }); await this.save(); return { ok: true };
    }
    if (path === '/admin/joincode') {
      deptCheck(b.dept); m.joinCodes[b.dept] = joinCode();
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


  findInvite(code, request) {
    const now = Date.now(), ip = String((request && request.headers && (request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For'))) || 'x').slice(0, 64);
    if (!this.invFailMap || this.invFailMap.size > 2000) this.invFailMap = new Map(); /* per client address, so one noisy client cannot lock everyone out */
    this.invFails = (this.invFailMap.get(ip) || []).filter((t) => t > now - 600000); this.invFailMap.set(ip, this.invFails);
    if (this.invFails.length >= 20) throw new HttpError(429, 'slow_down', 'Too many tries. Wait a few minutes.');
    const cd = String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    for (const u of Object.values(this.cache.users)) if (u.invite && u.invite.exp > now && cd.length === u.invite.code.length && safeEq(cd, u.invite.code)) return u;
    this.invFails.push(now); throw new HttpError(404, 'bad_invite', 'That invite link is not valid or has expired. Ask your admin for a new one.');
  }

  /* ---- import safety: diff, snapshot, history, rename ---- */
  bump(d, by) { const dm = (this.cache.meta.deptMeta[d] = this.cache.meta.deptMeta[d] || { ver: 0 }); dm.ver = (dm.ver || 0) + 1; dm.by = by; dm.t = Date.now(); }
  addFeed(items) {
    const c = this.cache, cut = Date.now() - FEED_DAYS * 86400000;
    c.feed = items.concat(c.feed).filter((f) => f.t > cut).slice(0, MAX_FEED); c.dirty.add('F');
  }
  effectiveCell(dept, key, k) {
    const c = this.cache, ed = c.meta.edits.cells[key + '|' + dept];
    if (ed && Object.prototype.hasOwnProperty.call(ed, k)) return ed[k];
    const L = c.layers[dept]; if (!L) return '';
    const uu = c.users[key], lk = normKey(uu ? uu.name : key);
    const e = (L.entries || []).find((x) => normKey(x.person) === lk && x.k === k);
    return e ? e.text : '';
  }
  cleanImport(g) {
    g = g || {};
    const entries = (Array.isArray(g.entries) ? g.entries : []).filter((e) => e && typeof e.person === 'string' && (isIso(e.k) || isDow(e.k))).map((e) => ({ person: clip(e.person, 40), k: e.k, text: clip(e.text, 30) }));
    { const last = new Map(); entries.forEach((e, i) => last.set(normKey(e.person) + '|' + e.k, i)); if (last.size !== entries.length) { const keep = new Set(last.values()); for (let i = entries.length - 1; i >= 0; i--) if (!keep.has(i)) entries.splice(i, 1); } } // one cell per person and day, last one wins, as the app shows it
    const starts = (Array.isArray(g.starts) ? g.starts : []).filter((e) => e && (isIso(e.k) || isDow(e.k))).map((e) => (e.m ? { k: e.k, text: clip(e.text, 12), m: 1 } : e.a ? { k: e.k, text: clip(e.text, 12), a: 1 } : e.e ? { k: e.k, text: clip(e.text, 100), e: 1 } : { k: e.k, text: clip(e.text, 12) }));
    const people = (Array.isArray(g.people) ? g.people : []).map((p) => clip(p, 40).trim()).filter(Boolean).slice(0, 400);
    const ks = entries.concat(starts).map((e) => e.k).filter(isIso).sort();
    return { entries, starts, people, dups: (Array.isArray(g.dups) ? g.dups : []).map((x) => clip(x, 40)).filter(Boolean).slice(0, 20), min: ks[0] || null, max: ks[ks.length - 1] || null, weekly: entries.concat(starts).some((e) => isDow(e.k)), fileName: clip(g.fileName, 80) };
  }
  validRenames(actor, d, list) {
    const c = this.cache, out = [], seen = new Set(), lm = this.lmap();
    for (const r of Array.isArray(list) ? list : []) {
      if (!r || typeof r.from !== 'string' || typeof r.to !== 'string') continue;
      const fk = lm.get(normKey(r.from)), tk = normKey(clip(r.to, 40));
      const u = fk && c.users[fk];
      if (!u || !tk || normKey(u.name) === tk || seen.has(fk) || !(u.depts || []).includes(d) || !this.canUser(actor, u)) continue;
      seen.add(fk); out.push({ key: fk, from: u.name, to: clip(r.to, 40).trim() });
    }
    return out;
  }
  oldCells(dept, inRange) {
    const c = this.cache, m = c.meta, L = c.layers[dept] || { entries: [] }, cells = new Map(), lm = this.lmap();
    const put = (pk, name, k, t, edited) => { let r = cells.get(pk); if (!r) { r = { name, days: new Map() }; cells.set(pk, r); } r.days.set(k, { t, edited }); };
    for (const e of L.entries || []) if (isIso(e.k) && inRange(e.k)) put(lm.get(normKey(e.person)) || normKey(e.person), e.person, e.k, e.text, false);
    for (const ck of Object.keys(m.edits.cells)) {
      const i = ck.indexOf('|'); if (ck.slice(i + 1) !== dept) continue;
      const pk = ck.slice(0, i), u = c.users[pk];
      for (const [k, t] of Object.entries(m.edits.cells[ck])) if (isIso(k) && inRange(k)) put(pk, u ? u.name : pk, k, t, true);
    }
    return cells;
  }
  crewOnly(dept, g, renames) { // imports never add people. Crew of this department keep their shifts; crew of another department become visitors on days with a real shift here
    const c = this.cache, ren = new Map((renames || []).map((r) => [r.key, r.to])), ok = new Set(), elsewhere = new Set();
    for (const u of Object.values(c.users)) {
      const nk = normKey(ren.get(u.key) || u.name);
      if ((u.depts || []).includes(dept)) ok.add(nk); else if ((u.depts || []).length) elsewhere.add(nk);
    }
    if (!ok.size) {
      if (elsewhere.size) throw new HttpError(400, 'bad_dept', '“' + dept + '” is not a department here yet. Add its crew with Replace crew list first, or the sheet may be using a different name for an existing department.');
      return Object.assign({}, g, { skipped: [], seed: true, visitors: new Map() }); // the very first file sets up the app
    }
    const NOVISIT = /^(NS|O|4O|V|4V|SP|H|JD|FMLA|OFF)$/i, ABBR = { florida: 'FL', ohio: 'OH', california: 'CA' };
    const real = (t) => { const x = String(t == null ? '' : t).trim(); return x !== '' && x !== '.' && !NOVISIT.test(x); };
    const homeOf = new Map(); for (const u of Object.values(c.users)) homeOf.set(normKey(ren.get(u.key) || u.name), (u.depts || []).map((d) => ABBR[String(d).toLowerCase().split(/\s+/)[0]]).filter(Boolean));
    const namesHome = (k, t) => { const hc = homeOf.get(k) || []; return hc.length && String(t).toUpperCase().split(/[\s\/\-–—:(,]+/).some((x) => hc.includes(x)); };
    const skipped = new Map(), visitors = new Map(), skipDays = new Map();
    const entries = g.entries.filter((e) => {
      const k = normKey(e.person); if (!k) return false;
      if (ok.has(k)) return true;
      if (elsewhere.has(k)) { if (!isIso(e.k) || !real(e.text) || namesHome(k, e.text)) return false; const v = visitors.get(k) || { name: e.person, days: 0 }; v.days++; visitors.set(k, v); return true; }
      if (!skipped.has(k)) skipped.set(k, e.person); if (isIso(e.k) && real(e.text)) { const sd = skipDays.get(k) || new Map(); sd.set(e.k, e.text); skipDays.set(k, sd); } return false;
    });
    for (const p of g.people) { const k = normKey(p); if (k && !ok.has(k) && !elsewhere.has(k) && !skipped.has(k)) skipped.set(k, p); }
    return Object.assign({}, g, { people: g.people.filter((n) => ok.has(normKey(n))), entries, skipped: [...skipped.values()], skipDays, visitors });
  }
  diffImport(dept, g, renames, limit) {
    g = this.crewOnly(dept, g, renames);
    limit = limit || MAX_LIST;
    const c = this.cache, m = c.meta, L = c.layers[dept] || { entries: [], starts: [], ranges: [] };
    const inRange = (k) => !!g.min && isIso(k) && k >= g.min && k <= g.max;
    const ren = new Map(renames.map((r) => [r.key, r.to]));
    const old = new Map(), kmap = new Map();
    for (const [pk, r] of this.oldCells(dept, inRange)) {
      const to = ren.get(pk), uu = c.users[pk], nk = normKey(to || (uu ? uu.name : r.name)), cur = old.get(nk);
      kmap.set(nk, pk);
      if (cur) { for (const [k, v] of r.days) cur.days.set(k, v); } else old.set(nk, { name: to || r.name, days: new Map(r.days) });
    }
    const neu = new Map();
    for (const e of g.entries) {
      if (!isIso(e.k)) continue;
      const nk = normKey(e.person); if (!nk) continue;
      let r = neu.get(nk); if (!r) { r = { name: e.person, days: new Map() }; neu.set(nk, r); }
      r.days.set(e.k, e.text);
    }
    // people
    const oldPeople = new Map();
    for (const u of Object.values(c.users)) if ((u.depts || []).includes(dept)) { const to = ren.get(u.key), lab = to || u.name; oldPeople.set(normKey(lab), lab); kmap.set(normKey(lab), u.key); }
    for (const [lk, uk] of this.lmap()) if (!kmap.has(lk)) kmap.set(lk, uk);
    const newPeople = new Map();
    for (const nm of g.people.concat(g.entries.map((e) => e.person))) { const k = normKey(nm); if (k && !newPeople.has(k) && !(g.visitors && g.visitors.has(k))) newPeople.set(k, nm); }
    const removed = [...oldPeople].filter(([k]) => !newPeople.has(k)).map(([k, n]) => ({ k, n }));
    const added = [...newPeople].filter(([k]) => !oldPeople.has(k)).map(([k, n]) => ({ k, n }));
    const removedK = new Set(removed.map((r) => r.k)), addedK = new Set(added.map((r) => r.k));
    // cell changes
    const lost = new Map(), changes = [], editsOver = []; let oldCount = 0, newCount = 0, changed = 0, addedCells = 0, removedCells = 0;
    for (const nk of new Set([...old.keys(), ...neu.keys()])) {
      const o = old.get(nk), n = neu.get(nk);
      const days = new Set([...(o ? o.days.keys() : []), ...(n ? n.days.keys() : [])]);
      for (const k of days) {
        const od = o && o.days.get(k), ot = od ? od.t : '', nt = n && n.days.get(k) || '';
        if (ot !== '') oldCount++; if (nt !== '') newCount++;
        if (removedK.has(nk)) { if (ot !== '') removedCells++; continue; }
        if (addedK.has(nk)) { if (nt !== '') addedCells++; continue; }
        if (ot !== nt) {
          if (ot !== '' && nt === '') lost.set(nk, (lost.get(nk) || 0) + 1);
          changed++; const row = { p: (n || o).name, pk: kmap.get(nk) || nk, k, o: ot, n: nt };
          if (changes.length < limit) changes.push(row);
          if (od && od.edited && editsOver.length < MAX_LIST) editsOver.push(row);
        }
      }
    }
    // crew start changes
    const oldS = new Map(); for (const s of L.starts || []) if (isIso(s.k) && inRange(s.k)) oldS.set((s.m ? 'm' : s.a ? 'a' : s.e ? 'e' : '') + s.k, s.text);
    for (const [k, t] of Object.entries(m.edits.starts[dept] || {})) if (inRange(k.replace(/^[mea](?=\d)/, ''))) oldS.set(k, t);
    const newS = new Map(); for (const s of g.starts) if (isIso(s.k)) newS.set((s.m ? 'm' : s.a ? 'a' : s.e ? 'e' : '') + s.k, s.text);
    const startChanges = [];
    for (const k of new Set([...oldS.keys(), ...newS.keys()])) { const o = oldS.get(k) || '', n = newS.get(k) || ''; if (o !== n && startChanges.length < MAX_LIST) startChanges.push({ k: k.replace(/^[mea](?=\d)/, ''), o, n, m: /^m\d/.test(k), a: /^a\d/.test(k), e: /^e\d/.test(k) }); }
    // rename suggestions
    const suggestions = [];
    // the most common value on each day across the crew; only days where a person differs from it say anything about who they are
    const tally = new Map();
    for (const r of old.values()) for (const [k, v] of r.days) { const t = tally.get(k) || new Map(); t.set(v.t, (t.get(v.t) || 0) + 1); tally.set(k, t); }
    const mode = (k) => { let best = '', n = 0; for (const [t, c] of tally.get(k) || []) if (c > n) { best = t; n = c; } return best; };
    for (const r of removed) for (const a of added) {
      const ro = old.get(r.k), an = neu.get(a.k); let common = 0, same = 0;
      if (ro && an) for (const [k, v] of ro.days) { if (v.t === '' || v.t === mode(k)) continue; common++; if (an.days.get(k) === v.t) same++; }
      const close = nameClose(r.n, a.n), sched = common >= 3 && same / common >= 0.9;
      if (close || sched) suggestions.push({ from: r.n, to: a.n, reason: close && sched ? 'similar name and the same unusual days (leave, swaps)' : close ? 'similar name' : 'the same unusual days (leave, swaps)', strong: close && (sched || common < 5) });
    }
    for (const r of removed) for (const [sk, sd] of g.skipDays || []) {
      const nm = g.skipped.find((n) => normKey(n) === sk); if (!nm) continue;
      const ro = old.get(r.k); let common = 0, same = 0;
      if (ro) for (const [k, v] of ro.days) { if (v.t === '' || v.t === mode(k)) continue; common++; if (sd.get(k) === v.t) same++; }
      const close = nameClose(r.n, nm), sched = common >= 3 && same / common >= 0.9;
      if ((close || sched) && !suggestions.some((x) => x.from === r.n && x.to === nm)) suggestions.push({ from: r.n, to: nm, reason: close && sched ? 'similar name and the same unusual days (leave, swaps)' : close ? 'similar name' : 'the same unusual days (leave, swaps)', strong: close && (sched || common < 5) });
    }
    const errors = g.dups.map((n) => 'Two rows are named “' + n + '” in ' + dept + '. Give each person their own name on the sheet (for example “' + n + ' J”) and load it again.');
    const alsoIn = [];
    for (const a of added) { const uk = kmap.get(a.k), uu = uk && c.users[uk]; if (uu && (uu.depts || []).some((x) => x !== dept)) alsoIn.push({ name: uu.name, depts: uu.depts.filter((x) => x !== dept) }); }
    const lostW = [...lost].filter(([, n]) => n >= 5).sort((a, b) => b[1] - a[1]);
    const lostWarn = lostW.slice(0, 6).map(([nk, n]) => { const nm = (neu.get(nk) || old.get(nk)).name, sim = added.find((a) => nameClose(nm, a.n)); return nm + ' loses ' + n + ' days of shifts but is still in the file.' + (sim ? ' “' + sim.n + '” is new and looks like the same person. If so, spell the name the same on every tab of the sheet.' : ' Check their row on the sheet.'); });
    if (lostW.length > 6) lostWarn.push((lostW.length - 6) + ' more people lose five or more days of shifts.');
    const prevDates = (L.ranges || []).reduce((acc, r) => [!acc[0] || r[0] < acc[0] ? r[0] : acc[0], !acc[1] || r[1] > acc[1] ? r[1] : acc[1]], [null, null]);
    const warnings = [];
    if (!g.entries.length) warnings.push('No shifts were found in this file for ' + dept + '.');
    if (g.skipped.length) warnings.push(g.skipped.length + (g.skipped.length === 1 ? ' name in the file is' : ' names in the file are') + ' not on the ' + dept + ' crew and ' + (g.skipped.length === 1 ? 'was' : 'were') + ' skipped: ' + g.skipped.slice(0, 8).join(', ') + (g.skipped.length > 8 ? '…' : '') + '. Admins add new crew from Admin tools.');
    if (g.visitors && g.visitors.size) warnings.push('Visiting from their home department (' + g.visitors.size + '): ' + [...g.visitors.values()].slice(0, 8).map((v) => v.name + ' ' + v.days + (v.days === 1 ? ' day' : ' days')).join(', ') + (g.visitors.size > 8 ? '…' : '') + '. These days belong to ' + dept + ' while they are here and replace their home schedule on those dates.');
    if (removed.length) warnings.push(removed.length + (removed.length === 1 ? ' crew member is' : ' crew members are') + ' not in this file, so their shifts on these dates are cleared. They stay on the crew.');
    if (oldPeople.size >= 5 && removed.length / oldPeople.size > 0.2) warnings.push('More than 20% of the crew is missing from this file. Is it the right file?');
    if (oldCount >= 20 && changed / oldCount > 0.25) warnings.push('A large share of existing shifts change (' + changed + ' of ' + oldCount + ').');
    if (oldCount >= 40 && newCount < oldCount * 0.6) warnings.push('This file has far fewer shifts (' + newCount + ') than what is loaded now (' + oldCount + ').');
    warnings.push(...lostWarn);
    if (editsOver.length) warnings.push(editsOver.length + ' manual edit' + (editsOver.length === 1 ? '' : 's') + ' made in the app will be replaced by the file.');
    return {
      ver: (m.deptMeta[dept] || {}).ver || 0, lastBy: (m.deptMeta[dept] || {}).by || null, lastAt: (m.deptMeta[dept] || {}).t || null,
      range: { min: g.min, max: g.max }, prevRange: { min: prevDates[0], max: prevDates[1] },
      errors, alsoIn, visiting: g.visitors ? [...g.visitors.values()] : [], people: { before: oldPeople.size, after: newPeople.size }, added: added.map((x) => x.n), skipped: g.skipped, removed: removed.map((x) => x.n), suggestions,
      shifts: { before: oldCount, after: newCount, changed, addedCells, removedCells },
      changes, changesTotal: changed, editsOver, startChanges, warnings, noChange: !changed && !startChanges.length && !added.length && !removed.length && !editsOver.length,
    };
  }
  snapshot(dept) {
    const c = this.cache, m = c.meta, cells = {};
    for (const ck of Object.keys(m.edits.cells)) if (ck.slice(ck.indexOf('|') + 1) === dept) cells[ck] = m.edits.cells[ck];
    return JSON.parse(JSON.stringify({
      layer: c.layers[dept] || null, cells, starts: m.edits.starts[dept] || {},
      members: Object.values(c.users).filter((u) => (u.depts || []).includes(dept)).map((u) => ({ key: u.key, name: u.name })),
      joinCode: m.joinCodes[dept] || null,
    }));
  }
  async saveHistory(entry, rec) {
    const m = this.cache.meta;
    await this.state.storage.put('H:' + entry.id, rec);
    m.history.unshift(entry);
    while (m.history.length > MAX_HISTORY) { const d = m.history.pop(); await this.state.storage.delete('H:' + d.id); }
  }
  async relabel(key, toName) {
    const c = this.cache, u = c.users[key]; if (!u) return;
    const oldLab = normKey(u.name), tk = this.lmap().get(normKey(toName)), target = tk && tk !== key ? c.users[tk] : null;
    let keep = u;
    if (target) {
      target.depts = [...new Set([...(target.depts || []), ...(u.depts || [])])];
      if (!target.pin && u.pin) { target.pin = u.pin; target.mustChange = u.mustChange; }
      if (RANK[u.role || 'member'] > RANK[target.role || 'member']) { target.role = u.role; target.adminDepts = u.adminDepts || []; }
      delete c.users[key]; keep = target;
      const E = c.meta.edits.cells;
      for (const ck of Object.keys(E)) { const i = ck.indexOf('|'); if (ck.slice(0, i) !== key) continue; const nk = target.key + ck.slice(i); E[nk] = Object.assign(E[nk] || {}, E[ck]); delete E[ck]; }
      for (const f of c.feed) if (f.pk === key) f.pk = target.key;
      c.dirty.add('F');
      const all = await this.state.storage.list({ prefix: 'S:' });
      for (const [k, v] of all) if (v.key === key) { v.key = target.key; await this.state.storage.put(k, v); }
    } else u.name = toName;
    for (const [d, L] of Object.entries(c.layers)) {
      let ch = false;
      for (const e of L.entries || []) if (normKey(e.person) === oldLab && e.person !== keep.name) { e.person = keep.name; ch = true; }
      if (ch) c.dirty.add('L:' + d);
    }
    c.dirty.add('users');
  }
  async applyImport(d, g, renames, actor) {
    const c = this.cache, m = c.meta, by = actor.name;
    const diff = this.diffImport(d, g, renames, MAX_FEED);
    if (diff.errors.length) throw new HttpError(400, 'bad_file', diff.errors.join(' '));
    const snap = this.snapshot(d);
    for (const r of renames) await this.relabel(r.key, r.to);
    g = this.crewOnly(d, g, renames.map((r) => ({ key: r.key, to: r.to })));
    const { entries, starts, people, min, max, weekly } = g;
    const inNew = (k) => (isDow(k) ? weekly : !!min && k >= min && k <= max);
    const L = c.layers[d] || { entries: [], starts: [], ranges: [], weekly: false };
    L.entries = L.entries.filter((e) => !inNew(e.k)).concat(entries);
    L.starts = L.starts.filter((e) => !inNew(e.k)).concat(starts);
    if (min) L.ranges = (L.ranges || []).concat([[min, max]]); if (weekly) L.weekly = true;
    L.fileName = g.fileName; L.loadedAt = Date.now(); L.by = by;
    c.layers[d] = L; c.dirty.add('L:' + d);
    for (const ck of Object.keys(m.edits.cells)) { if (ck.slice(ck.indexOf('|') + 1) !== d) continue; for (const k of Object.keys(m.edits.cells[ck])) if (inNew(k)) delete m.edits.cells[ck][k]; if (!Object.keys(m.edits.cells[ck]).length) delete m.edits.cells[ck]; }
    const so = m.edits.starts[d]; if (so) { for (const k of Object.keys(so)) if (inNew(k.replace(/^[mea](?=\d)/, ''))) delete so[k]; if (!Object.keys(so).length) delete m.edits.starts[d]; }
    if (g.seed) {
      const lm = this.lmap();
      for (const nm of people.concat(entries.map((e) => e.person))) {
        const lk = normKey(nm); if (!lk) continue;
        let key = lm.get(lk), u = key && c.users[key];
        if (!u) { u = this.newUser(nm); key = u.key; lm.set(lk, key); }
        if (!u.depts.includes(d)) u.depts.push(d);
        (m.order = m.order || {})[d] = (m.order[d] || []).concat(m.order[d] && m.order[d].includes(key) ? [] : [key]);
      }
    }
    if (!m.joinCodes[d]) m.joinCodes[d] = joinCode();
    this.bump(d, by);
    const id = Date.now().toString(36) + rand(3);
    const summary = { changed: diff.changesTotal, added: diff.added.length, removed: diff.removed.length, renamed: renames.length, starts: diff.startChanges.length };
    const fullChanges = diff.changes.slice();
    await this.saveHistory({ id, dept: d, t: Date.now(), by, kind: 'import', file: g.fileName, summary }, { id, dept: d, snap, changes: fullChanges, renames });
    const floor = todayUtc(-2), t = Date.now();
    this.addFeed(diff.changes.filter((x) => x.k >= floor).map((x) => ({ t, dept: d, pk: x.pk, name: x.p, k: x.k, o: x.o, n: x.n, by })));
    this.audit(by, 'Replaced ' + d + ' from ' + clip(g.fileName, 50) + ' (' + summary.changed + ' shifts changed' + (summary.added ? ', ' + summary.added + ' added' : '') + (summary.removed ? ', ' + summary.removed + ' removed' : '') + (summary.renamed ? ', ' + summary.renamed + ' renamed' : '') + ')', { depts: [d] });
  }
  async restoreSnapshot(d, rec, actor) {
    const c = this.cache, m = c.meta, by = actor.name, s = rec.snap;
    const now = this.snapshot(d);
    for (const r of (rec.renames || []).slice().reverse()) { const uk = this.lmap().get(normKey(r.to)); if (uk) await this.relabel(uk, r.from); }
    if (s.layer) { c.layers[d] = s.layer; } else { c.layers[d] = { entries: [], starts: [], ranges: [], weekly: false }; }
    c.dirty.add('L:' + d);
    for (const ck of Object.keys(m.edits.cells)) if (ck.slice(ck.indexOf('|') + 1) === d) delete m.edits.cells[ck];
    Object.assign(m.edits.cells, s.cells);
    if (Object.keys(s.starts || {}).length) m.edits.starts[d] = s.starts; else delete m.edits.starts[d];
    const want = new Set(s.members.map((x) => x.key));
    for (const mem of s.members) { const u = c.users[mem.key] || (c.users[mem.key] = { key: mem.key, name: mem.name, depts: [], role: 'member', created: Date.now() }); if (!u.depts.includes(d)) u.depts.push(d); }
    for (const u of Object.values(c.users)) if ((u.depts || []).includes(d) && !want.has(u.key)) { u.depts = u.depts.filter((x) => x !== d); if (!u.depts.length && !u.pin && (u.role || 'member') === 'member') delete c.users[u.key]; }
    if (s.joinCode) m.joinCodes[d] = s.joinCode;
    this.bump(d, by);
    const id = Date.now().toString(36) + rand(3);
    await this.saveHistory({ id, dept: d, t: Date.now(), by, kind: 'rollback', file: 'Undo of ' + (rec.id), summary: { changed: 0, added: 0, removed: 0, renamed: 0, starts: 0 } }, { id, dept: d, snap: now, changes: [], renames: [] });
    this.audit(by, 'Undid an import of ' + d + ' (restored the schedule from before it)', { depts: [d] });
  }

  async userOp(b, actor) {
    const c = this.cache, m = c.meta, by = actor.name, sc = this.scope(actor);
    const op = b.op;
    if (op === 'add') {
      const name = clip(b.name, 40).trim(), key = normKey(name), dept = b.dept;
      if (!key) throw bad('Enter a name.');
      if (typeof dept !== 'string' || !dept || dept.length > 40) throw bad('Bad department.');
      if (!this.canDept(actor, dept)) throw new HttpError(403, 'forbidden', 'You are not an admin for ' + dept + '.');
      if (!c.layers[dept] && !m.joinCodes[dept]) { c.layers[dept] = { entries: [], starts: [], ranges: [], weekly: false }; c.dirty.add('L:' + dept); }
      if (!m.joinCodes[dept]) m.joinCodes[dept] = joinCode();
      const lk0 = this.lmap().get(key), existing = lk0 ? c.users[lk0] : null;
      if (existing && existing.depts.includes(dept)) throw bad(existing.name + ' is already in ' + dept + '.');
      if (existing && existing.depts.length && !this.canUser(actor, existing)) throw new HttpError(403, 'forbidden', 'You cannot change this person.');
      const u = existing || this.newUser(name);
      u.depts.push(dept);
      if (b.pin !== undefined && b.pin !== '') { if (!validPin(String(b.pin))) throw bad('PIN must be 4 to 8 digits.', 'bad_pin'); u.pin = await makePin(String(b.pin)); u.mustChange = true; }
      this.bump(dept, by); this.audit(by, 'Added ' + u.name + ' to ' + dept, { dept, key: u.key }); c.dirty.add('users'); await this.save(); return { ok: true };
    }
    const u = c.users[normKey(b.key)];
    if (!u) throw bad('Unknown person.');
    if (!this.canUser(actor, u)) throw new HttpError(403, 'forbidden', 'You cannot change ' + u.name + '.');
    if (op === 'rename') {
      const nm = clip(b.name, 40).trim(); if (!nm || !normKey(nm)) throw bad('Enter a name.');
      const other = this.lmap().get(normKey(nm)); if (other && other !== u.key) throw bad('Someone else already uses that name on the sheets. Each person needs their own.');
      this.audit(by, 'Renamed ' + u.name + ' to ' + nm + ' (the name used on the sheets)', { key: u.key, dept: u.depts[0] }); await this.relabel(u.key, nm);
    } else if (op === 'remove') {
      if (u.role === 'owner') throw new HttpError(403, 'forbidden', 'The owner cannot be removed.');
      if (b.dept) { if (!this.canDept(actor, b.dept)) throw new HttpError(403, 'forbidden', 'Not your department.'); u.depts = u.depts.filter((d) => d !== b.dept); this.bump(b.dept, by); if (u.adminDepts) u.adminDepts = u.adminDepts.filter((d) => d !== b.dept); this.audit(by, 'Removed ' + u.name + ' from ' + b.dept, { dept: b.dept, key: u.key }); if (!u.depts.length && u.role === 'member') delete c.users[u.key]; }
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
      const role = b.role === 'deptadmin' ? 'admin' : b.role; // every administrator covers the whole organization
      if (!['member', 'admin', 'owner'].includes(role)) throw bad('Bad role.');
      if (u.role === 'owner' && (actor.role !== 'owner' || actor.key === u.key)) throw new HttpError(403, 'forbidden', 'An owner’s role can only be changed by another owner.');
      if (actor.role !== 'owner' && (role !== 'member' || u.role !== 'member')) throw new HttpError(403, 'forbidden', 'Only an owner can add or remove administrators.');
      if (role === 'deptadmin') {
        const ds = (Array.isArray(b.depts) ? b.depts : []).filter((d) => typeof d === 'string' && this.canDept(actor, d));
        if (!ds.length) throw bad('Pick at least one department.');
        u.adminDepts = ds;
      } else u.adminDepts = [];
      u.role = role;
      this.audit(by, u.name + ' is now ' + (role === 'member' ? 'a regular member' : role === 'owner' ? 'an owner' : 'an administrator'), { key: u.key });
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
