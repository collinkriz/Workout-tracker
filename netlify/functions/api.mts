import { getStore } from "@netlify/blobs"
import type { Config } from "@netlify/functions"
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto"

// Blobs: "auth" (passcode, sign-ins), "data" (workouts, settings), "whoop" (tokens), "cache" (last WHOOP pull).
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
const newData = () => ({ logs: {} as Record<string, any>, settings: { gameDays: [0, 1, 4], goal: 5, len: 15, swaps: {} as Record<string, string> } })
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
async function pull(s: Store, force: boolean) {
  const old: any = await s.get("cache", { type: "json" })
  if (old && Date.now() - old.at < (force ? 20e3 : 5 * 60e3)) return old
  let tok = await access(s)
  const since = new Date(Date.now() - 30 * 864e5).toISOString()
  const get = async (path: string): Promise<any[] | null> => {
    try {
      const go = (t: string) => fetch(WH + "/developer/v2/" + path, { headers: { authorization: "Bearer " + t }, signal: AbortSignal.timeout(7000) })
      let r = await go(tok)
      if (r.status === 401) { tok = await access(s, tok); r = await go(tok) }
      if (!r.ok) { console.error("WHOOP", path.split("?")[0], r.status); return null }
      return ((await r.json()) as any).records ?? []
    } catch (e) { if (e instanceof Oops && e.message === "reconnect") throw e; console.error("WHOOP", path.split("?")[0], String(e)); return null }
  }
  // One at a time for the first call so an expired token is replaced once, then the rest together.
  const cycles = await get("cycle?limit=3")
  const [recs, sleeps, works] = await Promise.all([get("recovery?limit=3"), get("activity/sleep?limit=6"), get("activity/workout?limit=25&start=" + since)])
  if (!cycles && !recs && !works) throw new Oops("busy", 503)
  const c = cycles?.[0], rec = recs?.find(x => c && x.cycle_id === c.id), sl = sleeps?.find(x => !x.nap && (rec ? x.id === rec.sleep_id : c && x.cycle_id === c.id))
  const st = sl?.score?.stage_summary
  const out = {
    at: Date.now(),
    recovery: rec?.score?.recovery_score ?? null, hrv: rec?.score?.hrv_rmssd_milli ?? null, rhr: rec?.score?.resting_heart_rate ?? null,
    sleepMs: st ? st.total_light_sleep_time_milli + st.total_slow_wave_sleep_time_milli + st.total_rem_sleep_time_milli : null,
    strain: c?.score?.strain ?? null, steps: c?.step_count ?? c?.score?.step_count ?? null, cycleStart: c?.start ?? null,
    workouts: (works ?? []).map(w => ({ id: String(w.id), sport: String(w.sport_name ?? "Activity"), start: w.start, end: w.end, strain: w.score?.strain ?? null, hr: w.score?.average_heart_rate ?? null })),
    missing: [["recovery", recs], ["strain and steps", cycles], ["sleep", sleeps], ["workouts", works]].filter(x => !x[1]).map(x => x[0]),
  }
  await s.setJSON("cache", out)
  return out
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
      await update(s, "whoop", newWhoop, d => keepTokens(d, t)); await s.delete("cache")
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
      const d = { ...newData(), ...(await s.get("data", { type: "json" }) ?? {}) }, w: any = await s.get("whoop", { type: "json" }), k = keys()
      return json({ ...d, whoop: { on: !!w?.access && !w.bad, lost: !!w?.bad, keys: !!(k.id && k.secret) } })
    }
    if (path === "log" && post) { const l = cleanLog(body); await update(s, "data", newData, d => { d.logs[l.id] = l }); return json({ ok: true }) }
    if (path === "delete" && post) { if (ID.test(body.id)) await update(s, "data", newData, d => { delete d.logs[body.id] }); return json({ ok: true }) }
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
    if (path === "whoop/disconnect" && post) {
      try { const t = await access(s); await fetch(WH + "/developer/v2/user/access", { method: "DELETE", headers: { authorization: "Bearer " + t }, signal: AbortSignal.timeout(7000) }) } catch { /* forget it here either way */ }
      await s.delete("whoop"); await s.delete("cache"); return json({ ok: true })
    }
    return json({ error: "Not found." }, 404)
  } catch (e) {
    if (e instanceof Oops) return json({ error: e.message }, e.status)
    console.error(e); return json({ error: "Something went wrong on the server. Try again." }, 500)
  }
}
export const config: Config = { path: "/api/*" }
