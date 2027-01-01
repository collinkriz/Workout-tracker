import { getStore } from "@netlify/blobs"
import type { Config } from "@netlify/functions"
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto"

// Blobs: "auth" (passcode, sign-ins), "data" (workouts, settings), "whoop" (tokens), "archive" (WHOOP history).
const WH = "https://api.prod.whoop.com"
const SCOPES = "read:recovery read:cycles read:sleep read:workout offline"
const store = () => getStore({ name: "workout-tracker", consistency: "strong" })
type Store = ReturnType<typeof store>
class Oops extends Error { status: number; constructor(m: string, status = 400) { super(m); this.status = status } }
const json = (b: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(b, { status, headers: { "cache-control": "no-store", ...headers } })
const sha = (s: string) => createHash("sha256").update(s).digest("hex")
const hash = (p: string, salt: string) => scryptSync(p, salt, 32).toString("hex")
const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))
const num = (v: unknown, lo: number, hi: number) => { const n = Number(v); return Number.isFinite(n) && n >= lo && n <= hi ? n : null }
const DAY = /^\d{4}-\d{2}-\d{2}$/, ID = /^[a-z0-9-]{1,40}$/

// Etag-checked write with retry, so two saves at once can't erase each other.
async function update<T>(s: Store, key: string, make: () => any, fn: (d: any) => T): Promise<T> {
  for (let i = 0; i < 8; i++) {
    const cur = await s.getWithMetadata(key, { type: "json" })
    const doc = { ...make(), ...(cur?.data ?? {}) }
    const out = fn(doc)
    const { modified } = await s.setJSON(key, doc, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true })
    if (modified) return out
    await new Promise(r => setTimeout(r, 40 + Math.random() * 120 * (i + 1)))
  }
  throw new Error("could not save " + key)
}
const newAuth = () => ({ hash: "", salt: "", tokens: {} as Record<string, number>, fails: [] as number[] })
// gameDays: 0 is Sunday
const newData = () => ({ logs: {} as Record<string, any>, settings: { gameDays: [0, 1, 4], goal: 5, len: 15, swaps: {} as Record<string, string>,
  // sleep and bed are minutes (bed counts from midnight)
  goals: { sleep: 450, bed: 1350, steps: 8000 }, habits: [] as { id: string, n: string, at: string }[] },
  checks: {} as Record<string, Record<string, 1>> })
// Fills in settings added since the data was first saved.
const withDefaults = (d: any) => { const n = newData(); d.settings = { ...n.settings, ...d.settings, goals: { ...n.settings.goals, ...d.settings?.goals } }; d.checks ??= {}; return d }
const newWhoop = () => ({ access: "", refresh: "", exp: 0, lock: 0, state: "", stateAt: 0, bad: false })

/* Passcode */
const cookieOf = (req: Request) => /(?:^|;\s*)wt=([a-f0-9]{48})/.exec(req.headers.get("cookie") ?? "")?.[1] ?? ""
async function signedIn(s: Store, req: Request) {
  const t = cookieOf(req); if (!t) return false
  const a = await s.get("auth", { type: "json" })
  return !!a?.tokens?.[sha(t)]
}
async function login(s: Store, pass: unknown) {
  const p = String(pass ?? "")
  if (p.length < 6 || p.length > 60) throw new Oops("Use a passcode with at least 6 characters.")
  const token = randomBytes(24).toString("hex"), now = Date.now()
  const r = await update(s, "auth", newAuth, d => {
    if (!d.hash) { d.salt = randomBytes(16).toString("hex"); d.hash = hash(p, d.salt) }
    else {
      d.fails = d.fails.filter((t: number) => t > now - 15 * 60e3)
      if (d.fails.length >= 8) return "wait"
      if (!same(hash(p, d.salt), d.hash)) { d.fails.push(now); return "no" }
    }
    d.fails = []; d.tokens[sha(token)] = now
    const keep = Object.entries(d.tokens).sort((a: any, b: any) => b[1] - a[1]).slice(0, 20)
    d.tokens = Object.fromEntries(keep)
    return "ok"
  })
  if (r === "wait") throw new Oops("Too many wrong tries. Wait 15 minutes, then try again.", 429)
  if (r === "no") throw new Oops("That passcode isn't right.", 401)
  return json({ ok: true }, 200, { "set-cookie": `wt=${token}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax` })
}

/* Workouts */
function cleanLog(l: any) {
  const mins = num(l?.mins, 0, 600)
  if (!l || !ID.test(l.id) || !DAY.test(l.d) || !ID.test(l.type) || mins === null || !Array.isArray(l.ex) || l.ex.length > 20) throw new Oops("That workout couldn't be read.")
  return {
    id: l.id, d: l.d, type: l.type, mins: Math.round(mins), at: num(l.at, 1.7e12, 4e12) ?? Date.now(),
    ex: l.ex.filter((e: any) => ID.test(e?.id) && Array.isArray(e.sets)).map((e: any) => ({
      id: e.id, w: num(e.w, 0, 1000) ?? 0, sets: e.sets.slice(0, 20).map((x: unknown) => num(x, 0, 9999)).filter((x: any) => x !== null),
    })),
  }
}
function setSettings(d: any, v: any) {
  withDefaults(d)
  const g = v?.goals
  if (g) for (const [k, lo, hi] of [["sleep", 240, 720], ["bed", 0, 1439], ["steps", 500, 50000]] as const) { const n = num(g[k], lo, hi); if (n !== null) d.settings.goals[k] = Math.round(n) }
  if (Array.isArray(v?.habits)) d.settings.habits = v.habits.filter((h: any) => ID.test(h?.id) && DAY.test(h?.at) && String(h?.n ?? "").trim()).slice(0, 12)
    .map((h: any) => ({ id: h.id, n: String(h.n).trim().slice(0, 40), at: h.at }))
  if (Array.isArray(v?.gameDays)) d.settings.gameDays = [...new Set(v.gameDays.filter((x: any) => Number.isInteger(x) && x >= 0 && x < 7))]
  if (Number.isInteger(v?.goal) && v.goal >= 1 && v.goal <= 7) d.settings.goal = v.goal
  if ([15, 30, 45].includes(v?.len)) d.settings.len = v.len
  if (v?.swaps && typeof v.swaps === "object") d.settings.swaps = Object.fromEntries(
    Object.entries(v.swaps).filter(([a, b]) => ID.test(a) && ID.test(String(b))).slice(0, 80))
}

/* WHOOP */
const keys = () => ({ id: process.env.WHOOP_CLIENT_ID?.trim() ?? "", secret: process.env.WHOOP_CLIENT_SECRET?.trim() ?? "" })
const callbackUrl = (req: Request) => new URL(req.url).origin + "/api/whoop/callback"
const form = (o: Record<string, string>) => fetch(WH + "/oauth/oauth2/token", {
  method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(o), signal: AbortSignal.timeout(8000) })
const keepTokens = (d: any, t: any) => {
  d.access = t.access_token; d.refresh = t.refresh_token ?? ""; d.exp = Date.now() + (Number(t.expires_in) || 3600) * 1000; d.lock = 0; d.bad = false
}
async function access(s: Store, stale = ""): Promise<string> {
  for (let i = 0; i < 12; i++) {
    const w = { ...newWhoop(), ...(await s.get("whoop", { type: "json" }) ?? {}) }
    if (!w.access || w.bad) throw new Oops("reconnect", 409)
    if (w.exp > Date.now() + 60e3 && w.access !== stale) return w.access
    if (!w.refresh) { await update(s, "whoop", newWhoop, d => { if (d.access === w.access) d.bad = true }); throw new Oops("reconnect", 409) }
    // WHOOP kills the old refresh token each time, so only one request may refresh at once.
    const mine = await update(s, "whoop", newWhoop, d => {
      if (d.lock > Date.now() || d.refresh !== w.refresh) return false
      d.lock = Date.now() + 15e3; return true
    })
    if (!mine) { await new Promise(r => setTimeout(r, 600)); continue }
    const k = keys(); let r: Response
    try { r = await form({ grant_type: "refresh_token", refresh_token: w.refresh, client_id: k.id, client_secret: k.secret, scope: "offline" }) }
    catch { await update(s, "whoop", newWhoop, d => { d.lock = 0 }); throw new Oops("busy", 503) }
    if (r.ok) { const t: any = await r.json(); await update(s, "whoop", newWhoop, d => { if (d.refresh === w.refresh) keepTokens(d, t) }); return t.access_token }
    console.error("WHOOP refresh failed", r.status)
    const dead = r.status === 400 || r.status === 401
    await update(s, "whoop", newWhoop, d => { if (d.refresh === w.refresh) { d.lock = 0; if (dead) d.bad = true } })
    throw new Oops(dead ? "reconnect" : "busy", dead ? 409 : 503)
  }
  throw new Oops("busy", 503)
}
// The calendar day something happened where the person was.
const local = (at: string, off: string, addH = 0) => {
  const m = /([+-])(\d\d):?(\d\d)/.exec(off ?? ""), ms = m ? (m[1] === "-" ? -1 : 1) * (+m[2] * 60 + +m[3]) * 6e4 : 0
  return new Date(Date.parse(at) + ms + addH * 36e5).toISOString()
}
const mins = (i: string) => +i.slice(11, 13) * 60 + +i.slice(14, 16)
// "archive" holds every day WHOOP has given us. Recent days refresh often; older ones are filled in once, a window at a time.
const newArchive = () => ({ at: 0, days: {} as Record<string, any>, workouts: {} as Record<string, any>, missing: [] as string[], before: "", empty: 0, done: false })
const show = (a: any) => ({ at: a.at, days: a.days, workouts: Object.values(a.workouts), missing: a.missing, before: a.before, done: a.done })

async function range(s: Store, start: string, end: string, strict: boolean) {
  let tok = await access(s), calls = 0
  const get = async (path: string): Promise<any[] | null> => {
    const all: any[] = []
    try {
      let next = ""
      for (let page = 0; page < 8; page++) {
        const u = `${WH}/developer/v2/${path}?${new URLSearchParams({ limit: "25", start, ...(end ? { end } : {}), ...(next ? { nextToken: next } : {}) })}`
        const go = (t: string) => { calls++; return fetch(u, { headers: { authorization: "Bearer " + t }, signal: AbortSignal.timeout(7000) }) }
        const used = tok; let r = await go(used)
        if (r.status === 401) { tok = await access(s, used); r = await go(tok) }
        if (!r.ok) {
          console.error("WHOOP", path, r.status)
          if (strict && (r.status === 429 || r.status >= 500)) throw new Oops("busy", 503)
          return page ? all : null
        }
        const j: any = await r.json(); all.push(...(j.records ?? []))
        if (!(next = j.next_token ?? "")) break
      }
      return all
    } catch (e) {
      if (e instanceof Oops && (strict || e.message === "reconnect")) throw e
      console.error("WHOOP", path, String(e))
      if (strict) throw new Oops("busy", 503)
      return all.length ? all : null
    }
  }
  const [cycles, recs, sleeps, works] = await Promise.all([get("cycle"), get("recovery"), get("activity/sleep"), get("activity/workout")])
  // Everything is filed under the day you woke up.
  const days: Record<string, any> = {}, sleepDay: Record<string, string> = {}, cycleDay: Record<string, string> = {}, R = Math.round
  for (const x of sleeps ?? []) {
    if (x.nap || !x.end) continue
    const st = x.score?.stage_summary, woke = local(x.end, x.timezone_offset), d = woke.slice(0, 10); sleepDay[x.id] = d
    if (!st) continue
    const deep = R(st.total_slow_wave_sleep_time_milli), rem = R(st.total_rem_sleep_time_milli), light = R(st.total_light_sleep_time_milli), sleepMs = deep + rem + light
    if (!sleepMs || (days[d]?.sleepMs ?? 0) >= sleepMs) continue
    const n = x.score.sleep_needed
    days[d] = { sleepMs, deep, rem, light, awake: R(st.total_awake_time_milli ?? 0), bed: mins(local(x.start, x.timezone_offset)), wake: mins(woke),
      need: n ? R(Math.max(0, n.baseline_milli + (n.need_from_sleep_debt_milli ?? 0) + (n.need_from_recent_strain_milli ?? 0) + (n.need_from_recent_nap_milli ?? 0))) : null }
  }
  const byCycle = Object.fromEntries((cycles ?? []).map(c => [c.id, c]))
  for (const x of recs ?? []) {
    const c = byCycle[x.cycle_id], d = sleepDay[x.sleep_id] ?? (c && local(c.start, c.timezone_offset, 12).slice(0, 10))
    if (!d) continue
    cycleDay[x.cycle_id] = d
    if (x.score) Object.assign(days[d] ??= {}, { recovery: R(x.score.recovery_score), hrv: R(x.score.hrv_rmssd_milli * 10) / 10, rhr: R(x.score.resting_heart_rate) })
  }
  for (const c of cycles ?? []) {
    const d = cycleDay[c.id] ?? local(c.start, c.timezone_offset, 12).slice(0, 10), o = days[d] ??= {}
    if (c.score) o.strain = Math.max(o.strain ?? 0, R((c.score.strain ?? 0) * 10) / 10)
    const n = c.step_count ?? c.score?.step_count; if (n != null) o.steps = Math.max(o.steps ?? 0, n)
  }
  const workouts: Record<string, any> = {}
  for (const w of works ?? []) if (w.end) workouts[w.id] = { sport: String(w.sport_name ?? "Activity"), d: local(w.start, w.timezone_offset).slice(0, 10), at: Date.parse(w.start), mins: R((Date.parse(w.end) - Date.parse(w.start)) / 6e4), strain: w.score?.strain == null ? null : R(w.score.strain * 10) / 10 }
  const missing = [["recovery", recs], ["strain and steps", cycles], ["sleep", sleeps], ["workouts", works]].filter(x => !x[1]).map(x => x[0] as string)
  return { days, workouts, missing, calls, found: [cycles, recs, sleeps, works].some(x => x?.length) }
}
function merge(a: any, r: { days: any, workouts: any }) {
  for (const [d, v] of Object.entries<any>(r.days)) {
    const o = a.days[d] ?? {}
    a.days[d] = { ...o, ...v }
    for (const k of ["strain", "steps"]) if (o[k] != null || v[k] != null) a.days[d][k] = Math.max(o[k] ?? 0, v[k] ?? 0)
  }
  Object.assign(a.workouts, r.workouts)
}
async function pull(s: Store, force: boolean) {
  const old: any = await s.get("archive", { type: "json" })
  if (old && Date.now() - old.at < (force ? 20e3 : 5 * 60e3)) return show(old)
  const start = new Date(Date.now() - 31 * 864e5).toISOString(), r = await range(s, start, "", false)
  if (r.missing.length === 4) throw new Oops("busy", 503)
  return show(await update(s, "archive", newArchive, a => { merge(a, r); a.at = Date.now(); a.missing = r.missing; a.before ||= start; return a }))
}
// One 75-day step further back. The app calls this until it says done.
async function older(s: Store) {
  const a: any = await s.get("archive", { type: "json" })
  if (!a?.before || a.done) return { done: !!a?.done, before: a?.before ?? "", calls: 0 }
  const from = new Date(Date.parse(a.before) - 75 * 864e5).toISOString()
  // Two days of overlap so nights on the seam aren't split.
  const r = await range(s, from, new Date(Date.parse(a.before) + 2 * 864e5).toISOString(), true)
  // The overlap always finds something, so only days before the seam count as progress.
  const fresh = Object.keys(r.days).some(d => d < a.before.slice(0, 10))
  return await update(s, "archive", newArchive, x => {
    if (x.before === a.before) { merge(x, r); x.before = from; x.empty = fresh ? 0 : x.empty + 1; x.done = x.empty >= 5 || from < "2014" }
    return { done: x.done, before: x.before, calls: r.calls }
  })
}
const home = (req: Request, q: string) => new Response(null, { status: 302, headers: { location: new URL("/?" + q, req.url).href, "cache-control": "no-store" } })

export default async (req: Request) => {
  const s = store(), path = new URL(req.url).pathname.replace(/^\/api\//, ""), post = req.method === "POST"
  try {
    // WHOOP sends people back here. The one-time state, only ever given to a signed-in person, proves it's theirs.
    if (path === "whoop/callback") {
      const q = new URL(req.url).searchParams, state = q.get("state") ?? ""
      const ok = await update(s, "whoop", newWhoop, d => {
        const good = !!d.state && state.length === 8 && same(state, d.state) && Date.now() - d.stateAt < 10 * 60e3
        if (good) d.state = ""
        return good
      })
      if (!ok) return home(req, "whoop=expired")
      if (q.get("error") || !q.get("code")) { console.error("WHOOP sign-in:", q.get("error"), q.get("error_description")); return home(req, q.get("error") === "invalid_scope" ? "whoop=scope" : "whoop=denied") }
      const k = keys()
      const r = await form({ grant_type: "authorization_code", code: q.get("code")!, client_id: k.id, client_secret: k.secret, redirect_uri: callbackUrl(req) })
      if (!r.ok) { console.error("WHOOP token", r.status, (await r.text()).slice(0, 300)); return home(req, r.status === 401 ? "whoop=keys" : "whoop=failed") }
      const t: any = await r.json()
      await update(s, "whoop", newWhoop, d => keepTokens(d, t)); await s.delete("archive")
      return home(req, "whoop=connected")
    }
    if (post && !(req.headers.get("content-type") ?? "").includes("application/json")) throw new Oops("Bad request.")
    const body: any = post ? await req.json().catch(() => ({})) : {}
    if (path === "login" && post) return await login(s, body.pass)
    if (!(await signedIn(s, req))) {
      const a = await s.get("auth", { type: "json" })
      return json({ error: "Sign in first.", fresh: !a?.hash }, 401)
    }
    if (path === "state" && !post) {
      const d = withDefaults({ ...newData(), ...(await s.get("data", { type: "json" }) ?? {}) }), w: any = await s.get("whoop", { type: "json" }), k = keys()
      return json({ ...d, whoop: { on: !!w?.access && !w.bad, lost: !!w?.bad, keys: !!(k.id && k.secret) } })
    }
    if (path === "log" && post) { const l = cleanLog(body); await update(s, "data", newData, d => { d.logs[l.id] = l }); return json({ ok: true }) }
    if (path === "delete" && post) { if (ID.test(body.id)) await update(s, "data", newData, d => { delete d.logs[body.id] }); return json({ ok: true }) }
    if (path === "check" && post) {
      if (!DAY.test(body.d) || !ID.test(body.id)) throw new Oops("That couldn't be read.")
      await update(s, "data", newData, d => { withDefaults(d); const c = d.checks[body.d] ??= {}; if (body.on) c[body.id] = 1; else delete c[body.id] })
      return json({ ok: true })
    }
    if (path === "settings" && post) { await update(s, "data", newData, d => setSettings(d, body)); return json({ ok: true }) }
    if (path === "logout" && post) {
      await update(s, "auth", newAuth, d => { delete d.tokens[sha(cookieOf(req))] })
      return json({ ok: true }, 200, { "set-cookie": "wt=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" })
    }
    if (path === "whoop/connect" && !post) {
      const k = keys(); if (!k.id || !k.secret) return home(req, "whoop=nokeys")
      const state = randomBytes(6).toString("base64url")
      await update(s, "whoop", newWhoop, d => { d.state = state; d.stateAt = Date.now() })
      const u = new URL(WH + "/oauth/oauth2/auth")
      u.search = new URLSearchParams({ response_type: "code", client_id: k.id, redirect_uri: callbackUrl(req), scope: SCOPES, state }).toString()
      return new Response(null, { status: 302, headers: { location: u.href, "cache-control": "no-store" } })
    }
    if (path === "whoop/data" && !post) return json(await pull(s, new URL(req.url).searchParams.has("now")))
    if (path === "whoop/older" && post) return json(await older(s))
    if (path === "whoop/disconnect" && post) {
      try { const t = await access(s); await fetch(WH + "/developer/v2/user/access", { method: "DELETE", headers: { authorization: "Bearer " + t }, signal: AbortSignal.timeout(7000) }) } catch { /* forget it here either way */ }
      await s.delete("whoop"); await s.delete("archive"); return json({ ok: true })
    }
    return json({ error: "Not found." }, 404)
  } catch (e) {
    if (e instanceof Oops) return json({ error: e.message }, e.status)
    console.error(e); return json({ error: "Something went wrong on the server. Try again." }, 500)
  }
}
export const config: Config = { path: "/api/*" }
