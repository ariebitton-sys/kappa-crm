import React, { useState, useMemo, useEffect, useCallback, useRef } from "react";
import {
  LayoutDashboard, Users, Plus, X, Phone, Mail, Search,
  TrendingUp, Clock, CheckCircle2, ChevronLeft,
  ArrowLeft, Target, Wallet, CalendarClock,
  RefreshCw, AlertCircle, Pencil, LayoutGrid, List, LogOut, UserCog,
  Maximize2, Minimize2, Trash2, Archive, RotateCcw, Megaphone, Power, Bell, ChevronDown, Lock,
  MessageCircle, ClipboardCheck, BarChart3, MoreHorizontal, Copy, SlidersHorizontal, CalendarPlus, Mic, Square
} from "lucide-react";

// ============ API ============
// שכבת ה-API ב-n8n. אם הכתובת משתנה, עדכן כאן בלבד.
const API_BASE = "https://ariebitton.app.n8n.cloud/webhook";
const API = {
  leads:  `${API_BASE}/crm/leads`,
  add:    `${API_BASE}/crm/lead/add`,
  update: `${API_BASE}/crm/lead/update`,
  stage:  `${API_BASE}/crm/lead/stage`,
  delete: `${API_BASE}/crm/lead/delete`,
  deleted: `${API_BASE}/crm/leads/deleted`,
  restore: `${API_BASE}/crm/lead/restore`,
  stats: `${API_BASE}/crm/stats`,
  costAdd: `${API_BASE}/crm/campaign-cost/add`,
  costDelete: `${API_BASE}/crm/campaign-cost/delete`,
  campaigns: `${API_BASE}/crm/campaigns`,
  campaignSave: `${API_BASE}/crm/campaign/save`,
  summarize: `${API_BASE}/crm/lead/summarize`,
  sendMarketing: `${API_BASE}/crm/lead/send-marketing`,
  users:    `${API_BASE}/crm/users`,
  userSave: `${API_BASE}/crm/user/save`,
  userDelete: `${API_BASE}/crm/user/delete`,
  taskTypes: `${API_BASE}/crm/task-types`,
  taskTypeSave: `${API_BASE}/crm/task-type/save`,
  taskTypeDelete: `${API_BASE}/crm/task-type/delete`,
  notifPrefs: `${API_BASE}/crm/notification-prefs`,
  notifPrefSave: `${API_BASE}/crm/notification-pref/save`,
  notifRules: `${API_BASE}/crm/notification-rules`,
  notifRuleSave: `${API_BASE}/crm/notification-rule/save`,
  notify: `${API_BASE}/crm/notify`,
  session: `${API_BASE}/crm/session`,
  sessionEnd: `${API_BASE}/crm/session/end`,
  journeySend: `${API_BASE}/crm/journey/send`,
};

// Every call to the server goes through here, so the sign-in travels with it.
// The key comes from crm/session (a Google sign-in checked by the server) and
// is good for 30 days; a 401 means it ran out or was withdrawn.
let serverKey = "";
let keyRefused = false; // the browser wasn't allowed to send the key; see below
let onSignedOut = () => {};
async function callServer(url, body) {
  const send = (withKey) => {
    const headers = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (withKey) headers.Authorization = `Bearer ${serverKey}`;
    return fetch(url, body === undefined ? { headers } : { method: "POST", headers, body: JSON.stringify(body) });
  };
  let res;
  const withKey = !!serverKey && !keyRefused;
  try {
    res = await send(withKey);
  } catch (e) {
    // Either there is no connection, or the browser was not allowed to send the
    // key to this address. Without the key only the second one succeeds.
    if (!withKey) throw e;
    res = await send(false);
    keyRefused = true;
  }
  if (res.status === 401) { onSignedOut(); throw new Error("signed out"); }
  if (!res.ok) throw new Error("bad status " + res.status);
  return res.json();
}
// For the calls that answer { ok: true } when the work was done.
async function askServer(url, body) {
  const out = await callServer(url, body);
  if (!out || out.ok !== true) throw new Error((out && (out.reason || out.error)) || "refused");
  return out;
}

// ============ Kappa brand ============
// action: the teal of buttons and links. The brand teal behind white text is
// too light to read comfortably, so anything with words on it uses this one.
const KAPPA = {
  teal: "#1FA9B8", tealDark: "#12717C", tealSoft: "#E8F6F8", action: "#0F7C88",
  graphite: "#4A4A4A", ink: "#2A2E33", sub: "#5B6778", line: "#E2E8F0",
};

// ============================================================
// Google Sign-In — restricted to @kappainv.com
// ------------------------------------------------------------
// ⚠️ REPLACE with the real OAuth Client ID before deploying.
// Google Cloud Console → APIs & Services → Credentials →
// Create Credentials → OAuth client ID → Web application →
// add https://kappa-crm.vercel.app under Authorized JavaScript origins.
const GOOGLE_CLIENT_ID = "297783038765-gg4nu6kfrcp37lao2f3nq9fqiagqpf25.apps.googleusercontent.com";
const ALLOWED_DOMAIN = "kappainv.com";

function b64urlToBytes(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
function b64urlToJson(b64url) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(b64url)));
}
let _jwksCache = null;
async function getGoogleJWKS() {
  if (_jwksCache) return _jwksCache;
  const res = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  _jwksCache = await res.json();
  return _jwksCache;
}
// Verifies a Google Identity Services ID token's RS256 signature against
// Google's live public keys (Web Crypto, no library/backend needed) and
// checks the core claims. This confirms the token really was issued by
// Google just now for our client — it is NOT the same as protecting the
// n8n webhooks themselves, which remain reachable directly by URL.
async function verifyGoogleIdToken(jwt) {
  try {
    const parts = String(jwt).split(".");
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const header = b64urlToJson(h);
    const payload = b64urlToJson(p);
    if (payload.aud !== GOOGLE_CLIENT_ID) return null;
    if (payload.iss !== "https://accounts.google.com" && payload.iss !== "accounts.google.com") return null;
    if (!payload.exp || payload.exp * 1000 < Date.now()) return null;
    const jwks = await getGoogleJWKS();
    const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(s), new TextEncoder().encode(`${h}.${p}`));
    return ok ? payload : null;
  } catch {
    return null;
  }
}
// Loads the Google Identity Services script once and initializes it,
// always dispatching to the LATEST onCredential closure via a ref.
function useGoogleIdentity(onCredential) {
  const [ready, setReady] = useState(!!(typeof window !== "undefined" && window.google && window.google.accounts));
  const cbRef = useRef(onCredential);
  cbRef.current = onCredential;
  useEffect(() => {
    if (ready) return;
    const existing = document.getElementById("google-identity-script");
    if (existing) { existing.addEventListener("load", () => setReady(true)); return; }
    const s = document.createElement("script");
    s.src = "https://accounts.google.com/gsi/client";
    s.async = true; s.defer = true; s.id = "google-identity-script";
    s.onload = () => setReady(true);
    document.head.appendChild(s);
  }, [ready]);
  useEffect(() => {
    if (!ready || !window.google || !window.google.accounts) return;
    window.google.accounts.id.initialize({
      client_id: GOOGLE_CLIENT_ID,
      callback: (response) => cbRef.current(response),
      auto_select: false,
    });
  }, [ready]);
  return ready;
}
function LoginScreen({ onCredential, error, checking }) {
  const ready = useGoogleIdentity(onCredential);
  const btnRef = useRef(null);
  useEffect(() => {
    if (ready && btnRef.current && window.google && window.google.accounts) {
      btnRef.current.innerHTML = "";
      window.google.accounts.id.renderButton(btnRef.current, {
        theme: "outline", size: "large", shape: "pill", text: "signin_with", locale: "iw",
      });
    }
  }, [ready]);
  return (
    <div dir="rtl" style={styles.loginWrap}>
      <style>{css}</style>
      <div style={styles.loginCard}>
        <div style={styles.loginLogoWrap}><img src="/Logo.jpg" alt="Kappa Real Estate Investments" style={styles.loginLogoImg} /></div>
        <h2 style={styles.loginTitle}>מערכת ה-CRM של קאפה</h2>
        <p style={styles.loginSub}>הכניסה מוגבלת לצוות קאפה בלבד (kappainv.com@)</p>
        <div style={styles.loginBtnWrap}>
          {!ready && <div style={styles.loginLoadingText}>טוען כניסה עם Google…</div>}
          <div ref={btnRef} />
          {checking && <div style={styles.loginLoadingText}>מאמת…</div>}
        </div>
        {error && <div style={styles.loginError}>{error}</div>}
      </div>
    </div>
  );
}

// ============ Pipeline stages ============
// color: dots, bars and borders. text: the darker shade used for words.
const STAGES = [
  { id: "new",        label: "חדש",            color: "#6366F1", soft: "#EEF0FF", text: "#4338CA" },
  { id: "contact",    label: "בתיאום פגישה",   color: "#0EA5E9", soft: "#E6F6FE", text: "#0369A1" },
  { id: "meeting",    label: "נקבעה פגישה",    color: "#8B5CF6", soft: "#F1EBFE", text: "#6D28D9" },
  // "future" = had the meeting, hasn't decided yet, needs follow-up. Every lead
  // here carries a next-call date (asked for on the way in).
  { id: "future",     label: "מתלבט",          color: "#F59E0B", soft: "#FEF4E2", text: "#B45309" },
  { id: "interested", label: "אמר כן ל-Kappa", color: "#10B981", soft: "#E6F8F1", text: "#047857" },
  // "closed" = the investor's money reached Kappa's account. It is the lead's
  // status only: the onboarding journey goes on after it.
  // It gets its own green (the old teal was a near-match for the brand
  // colour) and both terminal stages are muted, so board contrast goes to the
  // stages that still need work.
  { id: "closed",     label: "סגר",            color: "#15803D", soft: "#E7F6EC", text: "#166534", muted: true },
  { id: "lost",       label: "לא מעוניין",     color: KAPPA.sub, soft: "#F1F5F9", text: "#475569", muted: true },
];
const ALL_STAGES = STAGES;
const stageOf = (id) => ALL_STAGES.find((s) => s.id === id) || STAGES[STAGES.length - 1];
// Why a lead dropped out. "לא עונה" is kept apart from real objections: it
// says more about a campaign's lead quality than about the offer. The two
// original reasons stay so older leads keep a valid value.
const UNREACHABLE_REASON = "לא עונה / לא ניתן להשיג";
const LOST_REASONS = [
  UNREACHABLE_REASON, "סכום המינימום", "חשש מהשקעה בארה״ב",
  "תזמון / נזילות", "בחר בחלופה אחרת", "לא מתאים", "לא מעוניין",
];
// Stages that represent open, still-moving potential (excludes closed/lost).
const FUNNEL_STAGES = ["new", "contact", "meeting", "future", "interested"];
// Date fields (besides created_at) a lead can be filtered by, for the
// "other date" filter on the Leads screen.
const DATE_FILTER_FIELDS = [
  { id: "meeting_date", label: "מועד פגישה" },
  { id: "last_contact", label: "קשר אחרון" },
  { id: "next_call", label: "מועד שיחה הבאה" },
];

// ---- Tasks ----------------------------------------------------------------
// Tasks live on the lead itself as a JSON array in a "tasks" column, so they
// ride the existing update webhook — no new endpoint, and a task can never be
// orphaned from its lead. next_call stays as the single "next touch" date; a
// task is anything with an owner and a due date.
// Fallback only. Task types live in the TaskTypes tab and are fetched at
// startup; this list keeps the task form usable if that fetch fails.
// "other" is not a stored type — it's the free-text option in the UI.
const TASK_TYPES_FALLBACK = [
  { type_id: "call", label: "שיחה" },
  { type_id: "email", label: "מייל" },
  { type_id: "meeting", label: "פגישה" },
  { type_id: "doc", label: "מסמכים" },
];
const OTHER_TASK = "other";
// System task types that aren't rows in the TaskTypes tab.
const REFERRAL_FEE_TYPE = "referral_fee";
const BUILTIN_TASK_LABELS = { [OTHER_TASK]: "אחר", [REFERRAL_FEE_TYPE]: "דמי הפניה" };
const DEFAULT_TASK_OWNER = "ofer@kappainv.com";

// Notification catalogue. `admin` marks the ones only admins receive, and
// `on` marks the three that are enabled unless the user turns them off —
// deliberately only the ones tied to a person's own daily work, so the system
// doesn't train people to ignore its mail.
const NOTIFICATIONS = [
  { id: "task_assigned", label: "הוקצתה לי משימה", group: "התראות מיידיות", on: true },
  { id: "owner_changed", label: "ליד עבר לאחריותי", group: "התראות מיידיות" },
  { id: "lead_new", label: "ליד חדש נכנס", group: "התראות מיידיות", admin: true },
  { id: "lead_interested", label: "ליד אמר כן ל-Kappa", group: "התראות מיידיות", admin: true },
  { id: "lead_closed", label: "ליד סגר (הכסף התקבל)", group: "התראות מיידיות", admin: true },
  { id: "lead_lost", label: "ליד סומן כלא מעוניין", group: "התראות מיידיות", admin: true },
  { id: "lead_deleted", label: "ליד נמחק", group: "התראות מיידיות", admin: true },
  { id: "daily_calls", label: "שיחות להיום", group: "התראות יומיות", on: true },
  { id: "daily_tasks", label: "משימות להיום", group: "התראות יומיות", on: true },
  { id: "daily_overdue", label: "פיגורים", group: "התראות יומיות" },
  { id: "meeting_reminder", label: "פגישות היום ומחר", group: "התראות יומיות" },
  { id: "weekly_stuck", label: "לידים תקועים", group: "התראות שבועיות" },
  { id: "weekly_summary", label: "סיכום שבועי", group: "התראות שבועיות" },
];
const NOTIF_GROUPS = ["התראות מיידיות", "התראות יומיות", "התראות שבועיות"];

// ---- Notification permissions ------------------------------------------------
// An admin decides, per person and notification, whether it is blocked, left to
// the person, or mandatory. Rows live in the NotificationRules tab and only
// explicit decisions are stored: a cell nobody touched follows the role
// default below, which is exactly how notifications behaved before permissions
// existed. The n8n notification workflow applies the same rule on its side, so
// a blocked notification stays blocked even for someone on an old copy of this page.
const NOTIF_MODES = [
  { id: "off",  label: "חסום",    on: { bg: "#FEE2E2", fg: "#B91C1C", ring: "#FCA5A5" } },
  { id: "user", label: "לבחירתו", on: { bg: "#FFFFFF", fg: "#334155", ring: "#CBD5E1" } },
  { id: "on",   label: "חובה",    on: { bg: KAPPA.action, fg: "#FFFFFF", ring: KAPPA.action } },
];
const notifKey = (email, notifId) => `${String(email || "").trim().toLowerCase()}|${notifId}`;
const defaultNotifMode = (role, n) => (n.admin && role !== "admin" ? "off" : "user");
const notifModeFor = (rules, user, n) => rules[notifKey(user.email, n.id)] || defaultNotifMode(user.role, n);
// The person's own switch: their stored choice, else the catalogue default.
const ownNotifPref = (prefs, email, n) => {
  const k = notifKey(email, n.id);
  return Object.prototype.hasOwnProperty.call(prefs, k) ? prefs[k] : !!n.on;
};
const receivesNotif = (rules, prefs, user, n) => {
  const m = notifModeFor(rules, user, n);
  if (m === "on") return true;
  if (m === "off") return false;
  return ownNotifPref(prefs, user.email, n);
};

const TaskTypesCtx = React.createContext(null);
function useTaskTypes() {
  const v = React.useContext(TaskTypesCtx);
  if (v) return v;
  return { rows: TASK_TYPES_FALLBACK, active: TASK_TYPES_FALLBACK, state: "idle",
    label: (id) => (TASK_TYPES_FALLBACK.find((t) => t.type_id === id) || {}).label || "אחר",
    save: async () => false, remove: async () => false, reload: async () => {} };
}
// Assignee display: name when we know it, email otherwise.
const ownerLabel = (email, userRows) => {
  const key = String(email || "").trim().toLowerCase();
  const hit = (userRows || []).find((u) => u.email === key);
  return (hit && String(hit.name || "").trim()) || email;
};
function parseTasks(lead) {
  let raw = lead && lead.tasks;
  if (typeof raw === "string" && raw.trim()) {
    try { raw = JSON.parse(raw); } catch { raw = null; }
  }
  return Array.isArray(raw) ? raw.filter((t) => t && t.title) : [];
}
const newTaskId = () => "t" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);

// ---- next_call <-> call tasks -----------------------------------------------
// "מועד שיחה הבאה" and the lead's open call tasks describe the same thing, so a
// change to either side is mirrored onto the other inside updateLead — the one
// place every lead write goes through (edit form, inline dates, "דחה יום", the
// tasks screen, the task block in the drawer).
//   • next_call set/changed → the open call task that sat on the old date moves
//     to the new one; if there was none, a call task is created. Snoozing a call
//     therefore moves its task instead of piling up duplicates.
//   • next_call unchanged but no open call task on that date (a date entered
//     before this sync existed, or on the new-lead form) → the task is created
//     on the lead's next save, for any lead still in play (not closed/lost).
//   • call tasks changed (added, re-dated, completed, deleted) → next_call
//     becomes the earliest open call task's date. When the last open call task
//     that carried the current date is closed, next_call is cleared — a call
//     that already happened is no longer the "next" one.
const CALL_TYPE = "call";
const isOpenCall = (t) => !!t && !t.done && t.type === CALL_TYPE && !!parseDMY(t.due);
const earliestOpenCall = (tasks) => tasks.filter(isOpenCall)
  .sort((a, b) => parseDMY(a.due) - parseDMY(b.due))[0] || null;
const callSignature = (tasks) => JSON.stringify(tasks.filter(isOpenCall).map((t) => [t.id, t.due]).sort());
// Returns the extra fields to write alongside `data`, plus the task it created
// (if any) so the caller can send the usual "task assigned" notification.
function syncCallFields(before, data, { owner = "", title = "שיחה" } = {}) {
  const prevLead = before || {};
  const merged = { ...prevLead, ...data };
  const prevTasks = parseTasks(prevLead);
  const nextTasks = parseTasks(merged);
  const prevCall = String(prevLead.next_call || "");
  const nextCall = String(merged.next_call || "");
  const callDateChanged = data.next_call !== undefined && nextCall !== prevCall && !!parseDMY(nextCall);
  const callTasksChanged = data.tasks !== undefined && callSignature(prevTasks) !== callSignature(nextTasks);
  const inPlay = !["lost", "closed"].includes(String(merged.stage || ""));
  const missingTask = !!parseDMY(nextCall) && inPlay;

  if ((callDateChanged || missingTask) && !callTasksChanged) {
    if (nextTasks.some((t) => isOpenCall(t) && t.due === nextCall)) return { extra: {}, created: null };
    const linked = prevCall ? nextTasks.find((t) => isOpenCall(t) && t.due === prevCall) : null;
    if (linked) {
      return { extra: { tasks: JSON.stringify(nextTasks.map((t) => (t.id === linked.id ? { ...t, due: nextCall } : t))) }, created: null };
    }
    const created = {
      id: newTaskId(), title, type: CALL_TYPE, due: nextCall,
      owner, done: false, created_at: todayStr(), auto: true,
    };
    return { extra: { tasks: JSON.stringify([...nextTasks, created]) }, created };
  }
  if (callTasksChanged) {
    const first = earliestOpenCall(nextTasks);
    if (first) return { extra: first.due !== nextCall ? { next_call: first.due } : {}, created: null };
    const carriedDate = prevCall && prevTasks.some((t) => isOpenCall(t) && t.due === prevCall);
    return { extra: carriedDate && nextCall === prevCall ? { next_call: "" } : {}, created: null };
  }
  return { extra: {}, created: null };
}

// What a lead's tasks should be, given its stage and the mark beside the
// referrer's name. Returns the new list, or null when nothing has to change.
//   closed + "yes"      → one payment task (and the open question, if any, is done)
//   closed + "no"       → no open payment task, no open question
//   closed + undecided  → one task to decide, for leads that close from now on
//   not closed          → whatever this rule opened and nobody handled is withdrawn
// The payment task can be marked done but never deleted, so it never comes back.
function feeTasks(lead, owner) {
  const tasks = parseTasks(lead);
  const isFee = (t) => t.type === REFERRAL_FEE_TYPE;
  const pay = tasks.find((t) => isFee(t) && !t.ask), ask = tasks.find((t) => isFee(t) && t.ask);
  const open = (t) => !!t && !t.done && !!t.auto;
  const make = (question) => ({
    id: `${question ? "feeask" : "fee"}_${lead.id}`, title: question ? feeAskTitle(lead) : feePayTitle(lead), type: REFERRAL_FEE_TYPE,
    due: todayStr(), owner, done: false, created_at: todayStr(), auto: true, ...(question ? { ask: true } : {}),
  });
  const answered = (t) => (t === ask && open(ask) ? { ...t, done: true, done_at: todayStr() } : t);
  const mark = feeMark(lead);
  let next = tasks;
  if (lead.stage !== "closed") next = tasks.filter((t) => !(isFee(t) && open(t)));
  else if (mark === FEE_YES) next = tasks.map(answered).concat(pay ? [] : [make(false)]);
  else if (mark === FEE_NO) next = tasks.filter((t) => !(t === pay && open(pay))).map(answered);
  else if (isReferralLead(lead) && !pay && !ask) {
    const since = parseDMY(lead.stage_since);
    if (since && since >= FEE_ASK_FROM) next = tasks.concat([make(true)]);
  }
  return next.length === tasks.length && next.every((t, i) => t === tasks[i]) ? null : next;
}

// The six steps, by the names the investor sees in the emails (STEPS in the
// n8n journey workflow), so both sides of a phone call look at the same step.
const JOURNEY = ["ברוכים הבאים", "חתימה על ההסכם", "העברת סכום ההשקעה", "אישור קבלת ההשקעה", "יצירת גישה לחשבון ההשקעה", "סיום"];
const JOURNEY_LAST = JOURNEY.length;
// Kappa stopped using Agora in December 2026 and is building a system of its own.
// Until it opens there is no step 5: the investor confirms that the money arrived,
// and the last email goes out. When the system is ready, change this to true
// together with PORTAL_OPEN in the n8n journey workflow ("Match Investor Row").
const PORTAL_OPEN = false;
const JOURNEY_WAY = JOURNEY.map((label, i) => ({ n: i + 1, label })).filter((s) => s.n !== 5 || PORTAL_OPEN);
// The sheet keeps the numbers 1 to 6; on the screen the steps are counted as the
// investor sees them, so without step 5 the last one is number 5.
const stepNo = (n) => JOURNEY_WAY.findIndex((s) => s.n >= n) + 1 || JOURNEY_WAY.length;
const stepAfter = (n) => (JOURNEY_WAY.find((s) => s.n > n) || { n: JOURNEY_LAST }).n;
const stepBefore = (n) => JOURNEY_WAY.filter((s) => s.n < n).reduce((last, s) => s.n, 0);
// journey_stage = the last email that went out, journey_done = the last step the
// investor confirmed. What that means right now: whose move it is, what they
// have to do, and which email goes out next.
const JOURNEY_WAIT = {
  1: "שיאשר את הסכום והמסלולים", 2: "שיחתום על ההסכם", 3: "שיעביר את הכסף",
  4: "שיאשר שקיבל את העדכון", 5: "שייכנס לאזור האישי",
};
// To send email n, this is what Kappa has to have done first.
const JOURNEY_SEND = {
  1: { todo: "להתחיל את הליווי", button: "התחל ליווי" },
  2: { todo: "להכין ולשלוח את ההסכם ב-Smallpdf", button: "ההסכם נשלח ב-Smallpdf", ask: "ההסכם כבר נשלח למשקיע דרך Smallpdf?", tells: "שההסכם בדרך אליו, ואיך חותמים" },
  3: { todo: "לוודא שכל הצדדים חתמו", button: "כל הצדדים חתמו", ask: "ההסכם חתום על ידי כל הצדדים?", tells: "שההסכם חתום, ועם פרטי החשבון להעברה" },
  4: { todo: "לבדוק שהכסף הגיע לחשבון", button: "הכסף הגיע", ask: "כל סכום ההשקעה הגיע לחשבון של קאפה?", tells: "שהכסף התקבל. הליד יעבור ל\"סגר\"" },
  5: { todo: "לפתוח אזור אישי ולשלוח הזמנה", button: "האזור האישי מוכן", ask: "נפתח למשקיע אזור אישי, ונשלחה אליו הזמנה?", tells: "שהאזור האישי מוכן, ואיך נכנסים" },
  6: { todo: "לשלוח את המייל האחרון", button: "לשלוח את המייל האחרון", ask: "לשלוח את המייל האחרון?", tells: "מה צפוי מכאן והלאה, לפי המסלולים שלו", yes: "לשלוח" },
};
function journeyState(lead) {
  const sent = Number(lead && lead.journey_stage) || 0;
  const done = Number(lead && lead.journey_done) || 0;
  if (sent >= JOURNEY_LAST) return { sent, done, state: "finished" };
  if (sent <= 0) return { sent, done, state: "idle", next: 1 };
  if (done >= sent) return { sent, done, state: "ours", next: stepAfter(sent) };
  return { sent, done, state: "theirs", next: stepAfter(sent) };
}
// Who appears on the journey screen: everyone who said yes, and closed leads
// whose journey has started and isn't over yet.
const inJourney = (lead) => {
  const j = journeyState(lead);
  return lead.stage === "interested" ? j.state !== "finished" : (lead.stage === "closed" && j.sent > 0 && j.state !== "finished");
};

// Fallback campaign list. Campaigns now live in the Campaigns tab of the sheet
// and are fetched at startup; this list is only used if that fetch fails, so a
// network problem can never leave the new-lead form without a campaign field.
// "אחר" is not a stored campaign — it's the free-text escape hatch in the UI.
const CAMPAIGNS_FALLBACK = ["הפניה", "שיחה יזומה", "פנייה של הלקוח", "וובינר", "קמפיין פייסבוק", "נטוורקינג", "אתר אינטרנט - SEO", "PPC"];
const OTHER = "אחר";
// Filter key for a lead's campaign ("" collapses to a "no campaign" bucket).
const NO_CAMPAIGN = "__none";
const campaignKey = (lead) => String((lead && lead.campaign) || "").trim() || NO_CAMPAIGN;
const REFERRAL_CAMPAIGN = "הפניה";
const sameName = (a, b) => normText(a) === normText(b);
// The one list of campaigns that the campaigns screen and the data screen both
// show: every campaign on the managed list, also one that brought nobody yet,
// and after them any name that only a lead or a charge carries (typed by hand,
// so `row` is null). Most leads first; a tie keeps the managed order.
function campaignGroups(rows, leads, costs) {
  const groups = [], byKey = new Map();
  const groupFor = (name, row) => {
    const key = normText(name);
    if (!key) return null;
    if (!byKey.has(key)) {
      const g = { key, name: String(name).trim(), row: row || null, leads: [], costs: [] };
      byKey.set(key, g);
      groups.push(g);
    }
    return byKey.get(key);
  };
  rows.forEach((row) => groupFor(row.name, row));
  leads.forEach((l) => { const g = groupFor(l.campaign); if (g) g.leads.push(l); });
  costs.forEach((c) => { const g = groupFor(c.campaign); if (g) g.costs.push(c); });
  return groups.sort((a, b) => b.leads.length - a.leads.length);
}
// ---- Referral fees ----
// Not every referrer is paid. Next to the referrer's name there is a mark
// (referral_fee: "yes" / "no" / empty = not decided yet), and only "yes" opens a
// payment task once the lead is closed. A lead that closes undecided opens a
// task to decide instead.
const FEE_YES = "yes", FEE_NO = "no";
const feeMark = (lead) => {
  const v = String((lead && lead.referral_fee) || "").trim().toLowerCase();
  return v === FEE_YES || v === FEE_NO ? v : "";
};
const referrerOf = (lead) => String((lead && lead.referrer) || "").trim();
const isReferralLead = (lead) => !!referrerOf(lead) || String((lead && lead.campaign) || "").trim() === REFERRAL_CAMPAIGN;
// Leads from the public referral form carry the referrer's phone in their first
// note ("… ע״י NAME (PHONE)"); it goes into the fee task so it can be paid
// without digging. The number is wrapped in a left-to-right isolate so it
// doesn't scramble inside right-to-left text (in the CRM and in the email).
const referrerWithPhone = (lead) => {
  const who = referrerOf(lead) || "מי שהפנה (לא נרשם שם)";
  const m = String(lead.summary || "").match(/ע״י [^\n(]+\(([^)\n]+)\)/);
  const phone = m ? m[1].replace(/[\u2066-\u2069]/g, "").trim() : "";
  return `${who}${phone ? ` · \u2066${phone}\u2069` : ""}`;
};
const feePayTitle = (lead) => `תשלום דמי הפניה: ${referrerWithPhone(lead)}`;
const feeAskTitle = (lead) => `להחליט אם מגיעים דמי הפניה: ${referrerWithPhone(lead)}`;
// Leads that closed before the mark existed are left alone unless someone marks them.
const FEE_ASK_FROM = new Date(2026, 11, 25);
// How long after a manual move into / out of "סגר" the referral-fee rule waits
// (the toast's "בטל" stays on screen for 7 seconds).
const RECENT_MOVE_MS = 8000;

// Campaigns are shared by the lead forms, the stats tabs and the management
// screen, so they're provided via context rather than threaded through every
// component. The hook always returns a usable shape, so a component rendered
// outside the provider (or before the fetch lands) still works.
const CampaignsCtx = React.createContext(null);
function useCampaigns() {
  const v = React.useContext(CampaignsCtx);
  if (v) return v;
  return { rows: [], all: CAMPAIGNS_FALLBACK, active: CAMPAIGNS_FALLBACK, reload: () => {}, save: async () => false, state: "idle" };
}
// Events + campaign costs are one payload (/crm/stats) consumed by three
// screens (statistics, campaign management, a lead's stage history). One
// provider fetches it once and hands the same data to all of them.
const StatsCtx = React.createContext(null);
function useStats() {
  const v = React.useContext(StatsCtx);
  return v || { events: [], costs: [], state: "idle", ensure: () => {}, reload: async () => {}, fx: DEFAULT_FX, setFx: () => {} };
}

// Costs are recorded in shekels and dollars. Keeping them apart produces
// "₪12,000 + $400" — a figure nobody can rank or compare — so a single stored
// rate converts everything into one display currency, with the raw split kept
// as the tooltip.
const FX_KEY = "kappa_fx";
const DEFAULT_FX = { usdIls: 3.7, display: "ILS" };
function loadFx() {
  try {
    const raw = JSON.parse(localStorage.getItem(FX_KEY) || "null");
    if (raw && Number(raw.usdIls) > 0) return { usdIls: Number(raw.usdIls), display: raw.display === "USD" ? "USD" : "ILS" };
  } catch {}
  return DEFAULT_FX;
}

// ---- Users ----------------------------------------------------------------
// The team roster: who may sign in, what they may do, and who can own leads and
// tasks. Google sign-in proves who the person is; this decides the role. Nothing
// is shown until the roster arrived and the person is active on it.
const ROLES = [
  { id: "admin",  label: "מנהל",     hint: "הכול, כולל משתמשים, קמפיינים ומחיקה" },
  { id: "sales",  label: "מכירות",   hint: "כל העבודה על לידים ומשימות" },
  { id: "viewer", label: "צפייה",    hint: "רואה הכול ולא משנה כלום" },
];
const roleLabel = (id) => (ROLES.find((r) => r.id === id) || ROLES[1]).label;
const UsersCtx = React.createContext(null);
function useUsers() {
  const v = React.useContext(UsersCtx);
  return v || { rows: [], state: "idle", me: null, isAdmin: false, canEdit: false, emails: [], save: async () => false, remove: async () => false, reload: async () => {} };
}

const TRACKS = ["Brick Capital", "Multi Single", "Fix and Flip", "Loan - 8%"];
// Tracks that support compound interest (ריבית דריבית). Only these show the toggle.
const COMPOUND_TRACKS = ["Multi Single", "Brick Capital"];
function isCompoundEligible(track) { return COMPOUND_TRACKS.indexOf(track) !== -1; }
// Normalize a lead's investments into an array of {track, amount, compound}.
// Falls back to the legacy single track+amount fields for older leads.
function parseInvestments(lead) {
  let raw = lead && lead.investments;
  if (typeof raw === "string" && raw.trim()) {
    try { raw = JSON.parse(raw); } catch { raw = null; }
  }
  if (Array.isArray(raw) && raw.length) {
    return raw.map((r) => ({
      track: r.track || "",
      amount: r.amount === "" || r.amount == null ? "" : Number(r.amount),
      compound: isCompoundEligible(r.track) ? !!r.compound : false,
    }));
  }
  // Legacy fallback: build a single row from track + amount
  if (lead && (lead.track || lead.amount)) {
    return [{ track: lead.track || "", amount: lead.amount === "" || lead.amount == null ? "" : Number(lead.amount), compound: false }];
  }
  return [];
}
function investmentsTotal(rows) {
  return rows.reduce((s, r) => s + (Number(r.amount) || 0), 0);
}
function investmentsTracksLabel(rows) {
  return rows.map((r) => r.track).filter(Boolean).join(", ");
}

// ============ Investment mix (תמהיל השקעה) ============
// The investor's total ("amount") is split across the tracks. Storage is the
// same as before: `investments` holds {track, amount, compound} for each track
// that has money in it, and `amount` holds the investor's total. The editor
// works on an "allocation": the total plus one row for every track, shown both
// in dollars and as a percentage of the total. A total that isn't fully split
// is allowed (the rest shows as not yet allocated); more than the total isn't.
const TRACK_COLORS = { "Brick Capital": "#1FA9B8", "Multi Single": "#6366F1", "Fix and Flip": "#F59E0B", "Loan - 8%": "#10B981" };
const trackColor = (t) => TRACK_COLORS[t] || "#94A3B8";
const pctOf = (amount, total) => (Number(total) > 0 ? ((Number(amount) || 0) / Number(total)) * 100 : 0);
const roundPct = (p) => Math.round(p * 10) / 10;
const fmtPct = (p) => roundPct(p).toLocaleString("en-US", { maximumFractionDigits: 1 }) + "%";
function allocationFromRows(rows, amount) {
  const byTrack = {};
  const extras = [];
  (rows || []).forEach((r) => {
    if (!r || !r.track) return;
    const amt = Number(r.amount) || 0;
    const have = byTrack[r.track];
    if (have) { have.amount += amt; have.compound = have.compound || !!r.compound; return; }
    const row = { track: r.track, amount: amt, compound: !!r.compound };
    byTrack[r.track] = row;
    if (TRACKS.indexOf(r.track) === -1) extras.push(row); // an old/unknown track is kept, not dropped
  });
  const out = TRACKS.map((t) => byTrack[t] || { track: t, amount: 0, compound: false }).concat(extras)
    .map((r) => ({ track: r.track, amount: r.amount || "", compound: isCompoundEligible(r.track) ? !!r.compound : false }));
  const total = Number(amount) || investmentsTotal(out);
  return { total: total || "", rows: out };
}
function allocationFromLead(lead) {
  return allocationFromRows(parseInvestments(lead), lead && lead.amount);
}
// The figures the editor shows: what's split, what's left, and whether it adds up.
function allocationStatus(alloc) {
  const allocated = investmentsTotal(alloc.rows);
  const typed = Number(alloc.total) || 0;
  const total = typed || allocated;
  const diff = total - allocated;
  const state = total <= 0 ? "empty" : diff === 0 ? "ok" : diff > 0 ? "under" : "over";
  return { total, allocated, diff, state, pct: pctOf(allocated, total) };
}
// Changing the total keeps each track's percentage. When the split was complete
// it stays complete: a rounding dollar goes to the largest track.
function setAllocationTotal(alloc, newTotal) {
  const n = Number(newTotal) || 0;
  const before = allocationStatus(alloc);
  if (!before.allocated || n <= 0 || before.total <= 0) return { ...alloc, total: n || "" };
  const rows = alloc.rows.map((r) => {
    const amt = Number(r.amount) || 0;
    return { ...r, amount: amt ? Math.round((amt / before.total) * n) : "" };
  });
  if (before.state === "ok") {
    const sum = investmentsTotal(rows);
    if (sum !== n) {
      let big = 0;
      rows.forEach((r, i) => { if ((Number(r.amount) || 0) > (Number(rows[big].amount) || 0)) big = i; });
      rows[big] = { ...rows[big], amount: (Number(rows[big].amount) || 0) + (n - sum) };
    }
  }
  return { total: n, rows };
}
function setAllocationRow(alloc, i, patch) {
  return {
    ...alloc,
    rows: alloc.rows.map((r, idx) => {
      if (idx !== i) return r;
      const merged = { ...r, ...patch };
      if (!isCompoundEligible(merged.track)) merged.compound = false;
      return merged;
    }),
  };
}
// A percentage typed for a track becomes its dollars, from the typed total.
function setAllocationPct(alloc, i, pct) {
  const total = Number(alloc.total) || 0;
  if (total <= 0) return alloc;
  const p = Math.max(0, Number(pct) || 0);
  const amt = Math.round((total * p) / 100);
  return setAllocationRow(alloc, i, { amount: amt || "" });
}
// Puts whatever isn't allocated yet on one track.
function fillAllocationRemainder(alloc, i) {
  const { diff } = allocationStatus(alloc);
  if (diff <= 0) return alloc;
  return setAllocationRow(alloc, i, { amount: (Number(alloc.rows[i].amount) || 0) + diff });
}
// What gets saved on the lead. Returns null when the tracks add up to more
// than the total, which the editor won't save.
function allocationPayload(alloc) {
  const st = allocationStatus(alloc);
  if (st.state === "over") return null;
  const clean = alloc.rows.filter((r) => r.track && (Number(r.amount) || 0) > 0).map((r) => {
    const o = { track: r.track, amount: Number(r.amount) || 0 };
    if (isCompoundEligible(r.track)) o.compound = !!r.compound;
    return o;
  });
  return {
    investments: JSON.stringify(clean),
    amount: st.total || "", // the investor's total keeps KPIs/Kanban working
    track: investmentsTracksLabel(clean), // comma-joined tracks for legacy display
  };
}

const fmtMoney = (n) => {
  const num = Number(n);
  return !n || isNaN(num) ? "—" : "$" + num.toLocaleString("en-US");
};
// Search normalization: lowercase + collapsed whitespace.
const normText = (s) => String(s || "").toLowerCase().replace(/\s+/g, " ").trim();
// Google Sheets stores a typed 0544390113 as the number 544390113, dropping
// the leading zero. An Israeli number that arrives as bare digits with the
// zero missing (9 digits starting 5/7 = mobile/VoIP, 8 digits starting
// 2/3/4/8/9 = landline) gets it back for display. Anything typed with
// formatting (dashes, spaces, +) is shown exactly as entered.
const fmtPhone = (s) => {
  const raw = String(s == null ? "" : s).trim();
  if (!/^\d+$/.test(raw)) return raw;
  if (/^[57]\d{8}$/.test(raw) || /^[23489]\d{7}$/.test(raw)) return "0" + raw;
  return raw;
};
// Phone normalization: digits only, +972/972 rewritten to a local 0-prefix, so
// 052-123-4567, 0521234567, +972521234567 and a sheet-stripped 521234567 all
// match each other.
const normPhone = (s) => {
  let d = fmtPhone(s).replace(/[^\d]/g, "");
  if (d.startsWith("972")) d = "0" + d.slice(3);
  return d;
};
// Ready for a WhatsApp link: the full international number, digits only.
const waNumber = (s) => {
  const d = normPhone(s);
  if (d.length < 9) return "";
  return d.startsWith("0") ? "972" + d.slice(1) : d;
};
const waLink = (s) => (waNumber(s) ? `https://wa.me/${waNumber(s)}` : "");
const telLink = (s) => (normPhone(s).length >= 9 ? `tel:${fmtPhone(s).replace(/[^\d+*#]/g, "")}` : "");
const initials = (name) => (name || "?").split(" ").filter(Boolean).slice(0, 2).map((w) => w[0]).join("");
const todayStr = () => new Date().toLocaleDateString("en-GB");
// ---- Notes ----
// All of a lead's notes live in one text field, oldest first. A note opens with
// a stamp, "[dd/mm/yyyy · who wrote it]", and runs until the next stamp, so a
// note of several lines stays one note. Lines from before the first stamp are
// the text the lead was created with. (Older notes carry only the date.)
const NOTE_STAMP = /^\[(\d{1,2}[/.]\d{1,2}[/.]\d{4}[^\]\n]*)\][ \t]*/;
function parseNotes(summary) {
  const out = [];
  String(summary || "").split("\n").forEach((line) => {
    const m = line.match(NOTE_STAMP);
    if (m || !out.length) {
      const [date, ...who] = m ? m[1].split("·") : [""];
      out.push({ raw: line, date: date.trim(), by: who.join("·").trim(), text: m ? line.slice(m[0].length) : line });
    } else {
      const cur = out[out.length - 1];
      cur.raw += "\n" + line;
      cur.text += "\n" + line;
    }
  });
  return out.map((n) => ({ ...n, raw: n.raw.trim(), text: n.text.trim() })).filter((n) => n.text);
}
const noteEntries = (summary) => parseNotes(summary).reverse(); // newest first
// The line the WhatsApp button leaves in the notes. The page can only know that
// the chat was opened, not that the message was sent, and the line says so.
const WA_NOTE = "נפתחה הודעת WhatsApp עם החומר השיווקי";
// What was last said about the lead, so the line above doesn't count.
const lastNote = (summary) => { const n = noteEntries(summary).find((x) => x.text !== WA_NOTE); return n ? n.text.replace(/\s*\n\s*/g, " ") : ""; };
const noteRaw = (n) => (n.date ? `[${n.date}${n.by ? ` · ${n.by}` : ""}] ${n.text}` : n.text);
// A line inside a note that looks like a stamp would split it in two on the way
// back, so it gets a leading space.
const noteBody = (text) => String(text || "").trim().replace(/\r/g, "").replace(/\n\[(?=\d{1,2}[/.])/g, "\n [");
const newNote = (text, by) => noteRaw({ date: todayStr(), by: String(by || "").replace(/[\[\]\n·]/g, " ").trim(), text: noteBody(text) });
const withNote = (summary, raw) => { const cur = String(summary || "").trim(); return cur ? `${cur}\n${raw}` : raw; };

// ---- Lists that two people can add to ----
// Tasks and notes are lists inside one cell. What is sent is the change to the
// list ("add this task"), and the server applies it to whatever the list holds
// at that moment, so nobody's addition is lost.
function taskOps(before, after) {
  const was = new Map(before.map((t) => [t.id, t]));
  const is = new Set(after.map((t) => t.id));
  const ops = [];
  before.forEach((t) => { if (!is.has(t.id)) ops.push({ op: "del", id: t.id }); });
  after.forEach((t) => {
    const old = was.get(t.id);
    if (!old) { ops.push({ op: "add", task: t }); return; }
    const patch = {};
    Object.keys(t).forEach((k) => { if (JSON.stringify(t[k]) !== JSON.stringify(old[k])) patch[k] = t[k]; });
    if (Object.keys(patch).length) ops.push({ op: "set", id: t.id, patch });
  });
  return ops;
}
function noteOps(before, after) {
  const was = parseNotes(before).map((n) => n.raw), is = parseNotes(after).map((n) => n.raw);
  const gone = [], added = is.slice();
  was.forEach((r) => { const i = added.indexOf(r); if (i === -1) gone.push(r); else added.splice(i, 1); });
  // One out and one in at the same place is an edit; it keeps its place.
  if (gone.length === 1 && added.length === 1 && was.length === is.length) return [{ op: "edit", old: gone[0], entry: added[0] }];
  return gone.map((old) => ({ op: "del", old })).concat(added.map((entry) => ({ op: "add", entry })));
}
// Parse a dd/mm/yyyy string into a Date (or null if invalid/empty).
const parseDMY = (s) => {
  if (!s) return null;
  const m = String(s).match(/(\d{1,2})[\/.](\d{1,2})[\/.](\d{4})/);
  if (!m) return null;
  const d = new Date(Number(m[3]), Number(m[2]) - 1, Number(m[1]));
  return isNaN(d.getTime()) ? null : d;
};
// An hour as "14:30". The sheet may hand it back as a fraction of a day.
const clockText = (v) => {
  const s = String(v === null || v === undefined ? "" : v).trim(), n = Number(s);
  if (s && !isNaN(n) && n >= 0 && n < 1) {
    const min = Math.round(n * 1440) % 1440;
    return `${String(Math.floor(min / 60)).padStart(2, "0")}:${String(min % 60).padStart(2, "0")}`;
  }
  const m = s.match(/^(\d{1,2}):(\d{2})(?::\d{2})?\s*([ap])?/i);
  if (!m) return "";
  const h = m[3] ? (Number(m[1]) % 12) + (m[3].toLowerCase() === "p" ? 12 : 0) : Number(m[1]);
  return `${String(h).padStart(2, "0")}:${m[2]}`;
};
const startOfToday = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d; };
const fmtDMY = (d) => {
  const p = (n) => String(n).padStart(2, "0");
  return `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()}`;
};
const addDays = (d, n) => { const x = new Date(d); x.setDate(x.getDate() + n); return x; };
const dayDiff = (a, b) => Math.round((a - b) / 86400000);
const WEEKDAYS = ["ראשון", "שני", "שלישי", "רביעי", "חמישי", "שישי", "שבת"];
// "יום רביעי, 30.12" (with the year only when it isn't this one).
const fmtDay = (d) => `יום ${WEEKDAYS[d.getDay()]}, ${d.getDate()}.${d.getMonth() + 1}${d.getFullYear() !== new Date().getFullYear() && Math.abs(dayDiff(d, startOfToday())) > 180 ? `.${d.getFullYear()}` : ""}`;
// Hebrew counts: "שיחה אחת", "2 שיחות"; "אתמול", "לפני 3 ימים".
const countOf = (n, one, many) => (n === 1 ? one : `${n} ${many}`);
const daysText = (n) => (n === 1 ? "יום אחד" : n === 2 ? "יומיים" : `${n} ימים`);
const whenText = (n) => (n === 0 ? "היום" : n === 1 ? "מחר" : n === -1 ? "אתמול" : n > 0 ? `בעוד ${daysText(n)}` : `לפני ${daysText(-n)}`);
// The exact moment of an event: its id opens with the time it was written, in
// milliseconds. The date text beside it was stamped on the server's clock, two
// or three hours behind Israel, so it is only the fallback.
const eventTime = (e) => {
  const m = String((e && e.event_id) || "").match(/^(\d{13})(?!\d)/);
  if (m) return new Date(Number(m[1]));
  const d = parseDMY(e && e.changed_at);
  const t = String((e && e.changed_at) || "").match(/(\d{1,2}):(\d{2})/);
  if (d && t) d.setHours(Number(t[1]), Number(t[2]), 0, 0);
  return d;
};
// Every move of every lead, oldest first. A move that was undone within a few
// minutes (dropped on the wrong column, "בטל") never happened as far as dates
// and numbers go: it and the way back are both left out.
const UNDO_MS = 3 * 60000;
function movesByLead(events) {
  const all = new Map(), out = new Map();
  events.forEach((e) => {
    const id = String(e.lead_id || "").trim(), at = eventTime(e);
    if (!id) return;
    if (!all.has(id)) all.set(id, []);
    all.get(id).push({ from: String(e.from_stage || "").trim(), to: String(e.to_stage || "").trim(), at: at ? at.getTime() : 0 });
  });
  all.forEach((list, id) => {
    const kept = [];
    list.sort((a, b) => a.at - b.at).forEach((e) => {
      const last = kept[kept.length - 1];
      if (last && last.from && last.from === e.to && last.to === e.from && e.at - last.at <= UNDO_MS) kept.pop();
      else kept.push(e);
    });
    out.set(id, kept);
  });
  return out;
}
// How long a lead has sat in its current stage. The date is written on every
// move; moves made before that was fixed are completed from the history, and a
// lead that never moved counts from the day it was created.
const STAGE_AGE_LIMIT = 30; // days before a lead counts as "stuck"
const daysInStage = (lead) => {
  const d = parseDMY(lead && (lead.stage_since || lead.created_at));
  if (!d) return null;
  return Math.max(0, dayDiff(startOfToday(), d));
};
// Where the history also knows the hour, it is added as stage_at (for this page
// only, never saved), to put moves of the same day in order.
function fillStageDates(leads, events) {
  const moves = movesByLead(events);
  return leads.map((l) => {
    const last = (moves.get(String(l.id)) || []).slice(-1)[0];
    if (!last || !last.at || last.to !== l.stage) return l;
    const at = new Date(last.at), day = fmtDMY(at), have = parseDMY(l.stage_since);
    if (have && dayDiff(have, at) >= -1 && fmtDMY(have) !== day) return l;
    return { ...l, stage_since: day, stage_at: last.at };
  });
}
// "מתלבט" is left out: a lead there may wait months by design, and what needs
// attention is its follow-up date (red when due), not its time in the stage.
const STUCK_STAGES = FUNNEL_STAGES.filter((st) => st !== "future");
const isStuck = (lead) => STUCK_STAGES.includes(lead.stage) && (daysInStage(lead) || 0) >= STAGE_AGE_LIMIT;
// dd/mm/yyyy comparison
const isDue = (d) => {
  if (!d) return false;
  const p = (s) => { const [dd, mm, yy] = s.split("/").map(Number); return new Date(yy, mm - 1, dd); };
  try { return p(d) <= new Date(); } catch { return false; }
};
// Closed and lost leads are out of play: no call reminders, red "due" dates or
// "דחה יום" for them — the dashboard count and the call-task sync already
// follow the same rule. The stored date is left alone, so reopening a lead
// brings it back.
const OUT_OF_PLAY_STAGES = ["closed", "lost"];
const isInPlay = (lead) => !OUT_OF_PLAY_STAGES.includes(String((lead && lead.stage) || ""));
const isCallDue = (lead) => isInPlay(lead) && isDue(lead && lead.next_call);
// "דחה יום" counts from today when the date has already passed, so a call that
// is a week late moves to tomorrow and not to six days ago.
const snoozed = (dmy, days = 1) => {
  const d = parseDMY(dmy), t = startOfToday();
  return fmtDMY(addDays(d && d > t ? d : t, days));
};
// dd/mm/yyyy  ->  yyyy-mm-dd  (what <input type=date> needs)
const dmyToISO = (s) => {
  const d = parseDMY(s);
  if (!d) return "";
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
};
// yyyy-mm-dd  ->  dd/mm/yyyy  (what the sheet + logic store)
const isoToDMY = (s) => {
  if (!s) return "";
  const m = String(s).match(/(\d{4})-(\d{2})-(\d{2})/);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : "";
};

// ============================================================
// ---- The leads: what the server holds, plus edits still on their way ----
// Every edit is drawn at once on top of the last known server rows and leaves
// that layer only when the server answered. So a save that failed simply drops
// off the screen, and a background refresh can't undo a save in transit.
// Saves of one lead travel one after the other, never side by side: field edits
// that pile up behind a slow save leave together, a stage move leaves alone.
function createLeadStore(onChange) {
  let rows = [], edits = [], settled = [], view = [];
  const lanes = new Map();
  const draw = () => {
    const over = new Map();
    edits.forEach((e) => over.set(e.id, { ...(over.get(e.id) || {}), ...e.patch }));
    view = over.size ? rows.map((r) => (over.has(r.id) ? { ...r, ...over.get(r.id) } : r)) : rows;
    onChange(view);
  };
  // What was confirmed after a refresh left may be missing from its answer.
  const settle = (s) => { settled = settled.filter((x) => Date.now() - x.at < 120000).concat([{ ...s, at: Date.now() }]); };
  const run = async (id) => {
    const lane = lanes.get(id);
    if (!lane || lane.busy || !lane.waiting.length) return;
    lane.busy = true;
    const batch = [lane.waiting.shift()];
    while (batch[0].merge && lane.waiting.length && lane.waiting[0].merge === batch[0].merge) batch.push(lane.waiting.shift());
    let answer = null, problem = null;
    try { answer = (await batch[0].send(batch.map((j) => j.load))) || {}; } catch (e) { problem = e; }
    if (!problem) {
      const patch = Object.assign({}, ...batch.map((j) => j.edit.patch), answer);
      rows = rows.map((r) => (r.id === id ? { ...r, ...patch } : r));
      settle({ id, patch });
    }
    edits = edits.filter((e) => !batch.some((j) => j.edit === e));
    draw();
    lane.busy = false;
    batch.forEach((j) => (problem ? j.reject(problem) : j.resolve(true)));
    run(id);
  };
  return {
    get: (id) => view.find((l) => l.id === String(id)),
    busy: () => edits.length > 0,
    refresh(fresh, askedAt) {
      const late = settled.filter((x) => x.at >= askedAt);
      const added = late.filter((x) => x.added && !fresh.some((r) => r.id === x.id)).map((x) => x.added);
      rows = added.concat(fresh).filter((r) => !late.some((x) => x.removed && x.id === r.id))
        .map((r) => late.filter((x) => x.patch && x.id === r.id).reduce((a, x) => ({ ...a, ...x.patch }), r));
      draw();
    },
    // `send` gets the loads of every save that leaves in this trip and returns
    // whatever fields the server decided on itself.
    save(id, patch, { send, load, merge }) {
      const key = String(id);
      const edit = { id: key, patch };
      edits = [...edits, edit];
      if (!lanes.has(key)) lanes.set(key, { busy: false, waiting: [] });
      const done = new Promise((resolve, reject) => lanes.get(key).waiting.push({ edit, send, load, merge, resolve, reject }));
      draw();
      run(key);
      return done;
    },
    add(row) { rows = [row, ...rows.filter((r) => r.id !== row.id)]; settle({ id: row.id, added: row }); draw(); },
    remove(id) { const row = rows.find((r) => r.id === id); rows = rows.filter((r) => r.id !== id); settle({ id, removed: true }); draw(); return row; },
    putBack(row) { settled = settled.filter((x) => !(x.removed && x.id === row.id)); rows = [row, ...rows]; draw(); },
  };
}

// ============================================================
// Track viewport width so we can swap layouts on mobile.
function useIsMobile(breakpoint = 768) {
  const [isMobile, setIsMobile] = useState(
    typeof window !== "undefined" ? window.innerWidth <= breakpoint : false
  );
  useEffect(() => {
    const onResize = () => setIsMobile(window.innerWidth <= breakpoint);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [breakpoint]);
  return isMobile;
}

// ============================================================
// Every screen has an address, and so does an open lead: a refresh stays in
// place, "back" goes one step at a time, and a lead can be sent as a link.
const VIEWS = ["dashboard", "pipeline", "tasks", "journey", "stats", "campaigns", "notifications", "users"];
const readRoute = () => {
  const p = new URLSearchParams(window.location.search);
  const v = p.get("view");
  return { view: VIEWS.includes(v) ? v : "dashboard", lead: p.get("lead") || "", add: p.get("new") === "1" };
};
const routeUrl = (r) => {
  const p = new URLSearchParams({ view: r.view });
  if (r.lead) p.set("lead", r.lead);
  if (r.add) p.set("new", "1");
  return `${window.location.pathname}?${p.toString()}`;
};
const AUTH_KEY = "kappa_auth";
const readSession = () => {
  try {
    const s = JSON.parse(localStorage.getItem(AUTH_KEY) || "null");
    if (s && s.email && s.exp && s.exp * 1000 > Date.now()) return s;
    localStorage.removeItem(AUTH_KEY);
  } catch { /* no usable sign-in */ }
  return null;
};
const EMPTY_FILTERS = { createdFrom: "", createdTo: "", dateField: "meeting_date", dateFrom: "", dateTo: "", stages: [], campaigns: [], stuck: false };

export default function App() {
  const isMobile = useIsMobile();
  const [leads, setLeads] = useState([]);
  const storeRef = useRef(null);
  if (!storeRef.current) storeRef.current = createLeadStore(setLeads);
  const store = storeRef.current;
  const [status, setStatus] = useState("loading"); // loading | ready | error
  // Bumped each time fresh lead data arrives from the server, so rules that
  // must only act on server truth (not on optimistic local edits) can run.
  const [serverTick, setServerTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false); // manual refresh — spins the button only
  const [query, setQuery] = useState("");
  const [dragId, setDragId] = useState(null);
  const [toast, setToast] = useState(null);
  // One window at a time asks something about one lead:
  // { kind: "journey" | "follow" | "lost" | "summary" | "send" | "delete", id, … }
  const [prompt, setPrompt] = useState(null);
  const [binOpen, setBinOpen] = useState(false); // recycle bin of deleted leads
  const [moreOpen, setMoreOpen] = useState(false); // the phone's "עוד" menu

  // ---- Sign-in: Google proves who it is, the server decides what's allowed ----
  const [session, setSession] = useState(readSession);
  serverKey = (session && session.key) || "";
  const [authError, setAuthError] = useState("");
  const [authChecking, setAuthChecking] = useState(false);
  const myEmail = String((session && session.email) || "").toLowerCase();
  const handleGoogleCredential = useCallback(async (response) => {
    setAuthChecking(true);
    setAuthError("");
    try {
      const credential = response && response.credential;
      const payload = await verifyGoogleIdToken(credential);
      if (!payload) { setAuthError("ההתחברות נכשלה. נסה שוב."); return; }
      const email = String(payload.email || "").toLowerCase();
      const domainOk = payload.hd === ALLOWED_DOMAIN || email.endsWith("@" + ALLOWED_DOMAIN);
      if (!payload.email_verified || !domainOk) {
        setAuthError("הגישה מוגבלת לצוות קאפה בלבד (kappainv.com@).");
        return;
      }
      let sess = { email: payload.email, name: payload.name || email, picture: payload.picture || "", exp: payload.exp, key: "" };
      try {
        const out = await callServer(API.session, { credential });
        if (!out || out.ok !== true) {
          setAuthError(out && out.error === "not_allowed"
            ? "החשבון הזה לא ברשימת המשתמשים הפעילים. מנהל המערכת יכול להוסיף אותו."
            : "השרת לא אישר את הכניסה. נסה שוב.");
          return;
        }
        sess = { ...sess, key: out.key, exp: out.exp };
      } catch { /* no long sign-in right now; Google's own is good for an hour */ }
      localStorage.setItem(AUTH_KEY, JSON.stringify(sess));
      setSession(sess);
    } finally {
      setAuthChecking(false);
    }
  }, []);
  const dropSession = useCallback((message) => {
    localStorage.removeItem(AUTH_KEY);
    if (window.google && window.google.accounts) { try { window.google.accounts.id.disableAutoSelect(); } catch {} }
    setAuthError(message || "");
    setSession(null);
  }, []);
  const signOut = () => {
    if (serverKey) callServer(API.sessionEnd, {}).catch(() => {});
    dropSession("");
  };
  useEffect(() => {
    onSignedOut = () => dropSession("הכניסה פגה. התחבר שוב כדי להמשיך.");
    return () => { onSignedOut = () => {}; };
  }, [dropSession]);

  // Toasts can carry one action ("בטל" after a stage change, "לנסות שוב" after a
  // failed save), which also buys them a longer life on screen.
  const toastTimer = useRef(null);
  const flash = (msg, kind = "ok", action = null) => {
    if (toastTimer.current) clearTimeout(toastTimer.current);
    setToast({ msg, kind, action });
    // "busy" stays until the next message replaces it.
    toastTimer.current = setTimeout(() => setToast(null), kind === "busy" ? 90000 : kind === "err" && action ? 15000 : action ? 7000 : kind === "err" ? 5000 : 3200);
  };

  // ---- Where we are ----
  const [route, setRoute] = useState(readRoute);
  const routeRef = useRef(route);
  const promptRef = useRef(null);
  promptRef.current = prompt;
  // An open window that holds unsaved typing puts a function here. It answers
  // whether it's fine to leave, and when it isn't, asks the person itself.
  const leaveGuard = useRef(null);
  const goTo = useCallback((next, { replace = false } = {}) => {
    const r = { view: routeRef.current.view, lead: "", add: false, ...next };
    if (routeUrl(r) !== routeUrl(routeRef.current) || replace) {
      const inApp = replace ? !!(window.history.state && window.history.state.inApp) : true;
      window.history[replace ? "replaceState" : "pushState"]({ inApp }, "", routeUrl(r));
    }
    routeRef.current = r;
    setRoute(r);
  }, []);
  // Set while the app itself steps back to close a window, so that step isn't
  // mistaken for the person pressing "back".
  const ownStep = useRef(0);
  useEffect(() => {
    const onBack = () => {
      const cur = routeRef.current, next = readRoute(), own = ownStep.current > 0;
      ownStep.current = 0;
      const stay = () => window.history.pushState({ inApp: true }, "", routeUrl(cur));
      if (!own && promptRef.current) { setPrompt(null); stay(); return; }
      const leaving = (cur.lead && next.lead !== cur.lead) || (cur.add && !next.add);
      if (!own && leaving && leaveGuard.current && !leaveGuard.current()) { stay(); return; }
      routeRef.current = next;
      setRoute(next);
    };
    window.addEventListener("popstate", onBack);
    return () => window.removeEventListener("popstate", onBack);
  }, []);
  const view = route.view;
  const page = useRef(null);
  const setView = (v) => { setMoreOpen(false); goTo({ view: v }); if (page.current) page.current.scrollTop = 0; };
  const openLead = useCallback((l) => goTo({ lead: String(l && l.id ? l.id : l) }), [goTo]);
  // Closing a window returns to where it was opened from, so "back" doesn't
  // reopen it; a window opened straight from a link just closes.
  const closeWindow = useCallback(() => {
    if (Date.now() - ownStep.current < 500) return; // already on its way (a double tap)
    if (window.history.state && window.history.state.inApp) { ownStep.current = Date.now(); window.history.back(); }
    else goTo({}, { replace: true });
  }, [goTo]);

  // ---- Campaigns (shared with lead forms + stats + management screen) ----
  const [campaignRows, setCampaignRows] = useState([]);
  const [campaignState, setCampaignState] = useState("idle");
  const loadCampaigns = useCallback(async () => {
    setCampaignState((s) => (s === "ready" ? s : "loading"));
    try {
      const d = await callServer(API.campaigns);
      setCampaignRows(Array.isArray(d.campaigns) ? d.campaigns : []);
      setCampaignState("ready");
    } catch {
      setCampaignState((s) => (s === "ready" ? s : "error"));
    }
  }, []);
  const saveCampaign = async (row) => {
    try {
      await askServer(API.campaignSave, { ...row, created_by: session.email || "" });
      await loadCampaigns();
      return true;
    } catch { return false; }
  };
  // If the fetch failed we fall back to the built-in list rather than showing
  // an empty campaign picker, which would look like data loss to the user.
  const campaignsValue = useMemo(() => {
    const usable = campaignState === "ready" && campaignRows.length > 0;
    const all = usable ? campaignRows.map((c) => c.name) : CAMPAIGNS_FALLBACK;
    const active = usable ? campaignRows.filter((c) => c.active).map((c) => c.name) : CAMPAIGNS_FALLBACK;
    return { rows: campaignRows, all, active, reload: loadCampaigns, save: saveCampaign, state: campaignState };
  }, [campaignRows, campaignState, loadCampaigns]); // eslint-disable-line react-hooks/exhaustive-deps

  // ---- Users (team roster + roles) ----
  const [userRows, setUserRows] = useState([]);
  const [userState, setUserState] = useState("idle"); // idle | loading | ready | error
  const loadUsers = useCallback(async () => {
    setUserState((s) => (s === "ready" ? s : "loading"));
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const d = await callServer(API.users);
        const rows = (Array.isArray(d) ? d : d.users || []).map((u) => ({
          email: String(u.email || "").toLowerCase().trim(),
          name: u.name || "",
          role: ROLES.some((r) => r.id === u.role) ? u.role : "viewer",
          active: !(u.active === false || String(u.active).toLowerCase() === "false"),
          created_at: u.created_at || "",
        })).filter((u) => u.email);
        if (!rows.length) throw new Error("empty roster");
        setUserRows(rows);
        setUserState("ready");
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
    setUserState((s) => (s === "ready" ? s : "error"));
  }, []);
  const me = userRows.find((u) => u.email === myEmail) || null;
  // Without the server's word on who this is, nothing is shown.
  const access = userState === "ready" ? (me && me.active ? "ok" : "denied") : userState === "error" ? "error" : "checking";
  const canEdit = access === "ok" && me.role !== "viewer";
  const isAdmin = access === "ok" && me.role === "admin";
  const saveUser = useCallback(async (row) => {
    try {
      await askServer(API.userSave, { ...row, email: String(row.email || "").toLowerCase().trim(), created_by: myEmail });
      await loadUsers();
      return true;
    } catch { return false; }
  }, [myEmail, loadUsers]);
  const removeUser = useCallback(async (email) => {
    try {
      await askServer(API.userDelete, { email: String(email || "").toLowerCase().trim() });
      await loadUsers();
      return true;
    } catch { return false; }
  }, [loadUsers]);

  // ---- Task types (shared by the task form and the tasks screen) ----
  const [taskTypeRows, setTaskTypeRows] = useState([]);
  const [taskTypeState, setTaskTypeState] = useState("idle");
  const loadTaskTypes = useCallback(async () => {
    setTaskTypeState((s) => (s === "ready" ? s : "loading"));
    try {
      const d = await callServer(API.taskTypes);
      const list = Array.isArray(d) ? d : (d.taskTypes || []);
      setTaskTypeRows(list.filter((t) => t && t.type_id && t.label));
      setTaskTypeState("ready");
    } catch {
      setTaskTypeState((s) => (s === "ready" ? s : "error"));
    }
  }, []);
  const saveTaskType = useCallback(async (row) => {
    try { await askServer(API.taskTypeSave, row); await loadTaskTypes(); return true; } catch { return false; }
  }, [loadTaskTypes]);
  const removeTaskType = useCallback(async (typeId) => {
    try { await askServer(API.taskTypeDelete, { type_id: typeId }); await loadTaskTypes(); return true; } catch { return false; }
  }, [loadTaskTypes]);
  const taskTypesValue = useMemo(() => {
    const usable = taskTypeState === "ready" && taskTypeRows.length > 0;
    let rows = usable ? taskTypeRows : TASK_TYPES_FALLBACK;
    // The system leans on the call type, so it is there even if its row isn't.
    if (!rows.some((t) => t.type_id === CALL_TYPE)) rows = [TASK_TYPES_FALLBACK[0], ...rows];
    return {
      rows, active: rows.filter((t) => t.active !== false), state: taskTypeState,
      // Falls back to the stored id rather than a generic label, so a task whose
      // type was deleted still shows something meaningful instead of "אחר".
      label: (id) => {
        const hit = rows.find((t) => t.type_id === id);
        if (hit) return hit.label;
        if (BUILTIN_TASK_LABELS[id]) return BUILTIN_TASK_LABELS[id];
        return id ? String(id) : "אחר";
      },
      save: saveTaskType, remove: removeTaskType, reload: loadTaskTypes,
    };
  }, [taskTypeRows, taskTypeState, saveTaskType, removeTaskType, loadTaskTypes]);

  // Fire-and-forget: a notification that fails must never surface an error on
  // an action that already succeeded, so this deliberately swallows failures.
  const notify = useCallback((event, payload) => {
    callServer(API.notify, { event, actor: myEmail, payload: { actor_name: (session && session.name) || "", ...(payload || {}) } }).catch(() => {});
  }, [session, myEmail]);

  // ---- Stats (events + costs), fetched once and shared ----
  const [statsData, setStatsData] = useState({ events: [], costs: [] });
  const [statsState, setStatsState] = useState("idle");
  const statsAsked = useRef(false);
  const loadStats = useCallback(async () => {
    statsAsked.current = true;
    setStatsState((s) => (s === "ready" ? s : "loading"));
    try {
      const d = await callServer(API.stats);
      setStatsData({ events: d.events || [], costs: Array.isArray(d.costs) ? d.costs : [] });
      setStatsState("ready");
    } catch {
      setStatsState((s) => (s === "ready" ? s : "error"));
    }
  }, []);
  const ensureStats = useCallback(() => { if (!statsAsked.current) loadStats(); }, [loadStats]);
  const [fx, setFxState] = useState(loadFx);
  const setFx = useCallback((patch) => {
    setFxState((prev) => {
      const next = { ...prev, ...patch };
      try { localStorage.setItem(FX_KEY, JSON.stringify(next)); } catch {}
      return next;
    });
  }, []);
  const statsValue = useMemo(
    () => ({ events: statsData.events, costs: statsData.costs, state: statsState, ensure: ensureStats, reload: loadStats, fx, setFx }),
    [statsData, statsState, ensureStats, loadStats, fx, setFx]
  );

  // ---- Leads ----
  const lastLoad = useRef(0);
  const loadLeads = useCallback(async (silent = false) => {
    if (silent !== true) setStatus("loading");
    const askedAt = Date.now();
    lastLoad.current = askedAt;
    try {
      const data = await callServer(API.leads);
      store.refresh((data.leads || []).filter((l) => l && l.id !== undefined && l.id !== "").map((l) => ({ ...l, id: String(l.id), meeting_time: clockText(l.meeting_time) })), askedAt);
      setServerTick((t) => t + 1);
      setStatus("ready");
    } catch {
      if (silent !== true) setStatus("error");
    }
  }, [store]);
  // Manual refresh keeps the current screen on-screen (scroll position, open
  // columns, filters) and spins only the button.
  const refresh = async () => {
    setRefreshing(true);
    await Promise.all([loadLeads(true), statsAsked.current ? loadStats() : null]);
    setRefreshing(false);
  };
  useEffect(() => {
    if (!session) return;
    loadUsers(); loadLeads(); loadCampaigns(); loadTaskTypes();
  }, [session, loadUsers, loadLeads, loadCampaigns, loadTaskTypes]);
  // A quiet refresh every 30 seconds while the tab is in front, and as soon as
  // someone comes back to it (a phone that was in a pocket, for instance).
  useEffect(() => {
    if (!session) return undefined;
    const tick = () => { if (document.visibilityState === "visible" && Date.now() - lastLoad.current > 25000) loadLeads(true); };
    const id = setInterval(tick, 30000);
    document.addEventListener("visibilitychange", tick);
    return () => { clearInterval(id); document.removeEventListener("visibilitychange", tick); };
  }, [session, loadLeads]);
  // What the screens show: the leads, with stage dates completed from the
  // history where an old move didn't write them.
  useEffect(() => {
    if (access === "ok" && leads.some((l) => FUNNEL_STAGES.includes(l.stage) || l.stage === "closed")) ensureStats();
  }, [access, leads, ensureStats]);
  const shown = useMemo(() => fillStageDates(leads, statsData.events), [leads, statsData.events]);
  const selected = route.lead ? shown.find((l) => l.id === route.lead) || null : null;
  useEffect(() => {
    // The open lead is gone (deleted here or by someone else): close its card.
    if (route.lead && status === "ready" && serverTick && !leads.some((l) => l.id === route.lead)) goTo({}, { replace: true });
  }, [route.lead, status, serverTick, leads, goTo]);

  const matches = useMemo(() => searchLeads(shown, query), [shown, query]);
  const [pf, setPf] = useState(EMPTY_FILTERS);
  const [leadsMode, setLeadsMode] = useState("kanban"); // kanban | list
  const pipelineFiltered = useMemo(() => filterLeads(matches, pf), [matches, pf]);
  // Clicking a number opens the leads that make it up: as a list, and without
  // whatever was filtered before, so the count on screen is the same count.
  const openNumber = (stages, stuck = false) => {
    setQuery("");
    setPf({ ...EMPTY_FILTERS, stages, stuck });
    setLeadsMode("list");
    setView("pipeline");
  };

  const stats = useMemo(() => {
    const today = startOfToday().getTime();
    const sum = (ls) => ls.reduce((s, l) => s + (Number(l.amount) || 0), 0);
    // "Active" and "potential" count only leads still moving through the
    // funnel; closed (already won) and lost leads are done.
    const active = shown.filter((l) => FUNNEL_STAGES.includes(l.stage));
    const yes = shown.filter((l) => l.stage === "interested");
    const calls = shown.filter((l) => isInPlay(l) && parseDMY(l.next_call)).map((l) => parseDMY(l.next_call).getTime());
    return {
      total: active.length, interested: yes.length, pipeline: sum(active),
      committed: sum(shown.filter((l) => l.stage === "interested" || l.stage === "closed")),
      stuck: active.filter(isStuck).length,
      callsToday: calls.filter((t) => t === today).length, callsLate: calls.filter((t) => t < today).length,
    };
  }, [shown]);

  // Assignable people: active users from the roster, plus anyone already
  // carrying leads or tasks (so historical assignments never disappear).
  const owners = useMemo(() => {
    const set = new Set(userRows.filter((u) => u.active).map((u) => u.email));
    leads.forEach((l) => {
      if (l.owner) set.add(String(l.owner));
      parseTasks(l).forEach((t) => { if (t.owner) set.add(String(t.owner)); });
    });
    return Array.from(set).filter(Boolean).sort();
  }, [userRows, leads]);
  const usersValue = useMemo(
    () => ({ rows: userRows, state: userState, me, isAdmin, canEdit, emails: owners, save: saveUser, remove: removeUser, reload: loadUsers }),
    [userRows, userState, me, isAdmin, canEdit, owners, saveUser, removeUser, loadUsers]
  );
  const mayEdit = () => {
    if (canEdit) return true;
    flash("יש לך הרשאת צפייה בלבד, ולכן השינוי לא נשמר", "err");
    return false;
  };
  const myName = (me && me.name) || (session && session.name) || "";

  // ---- Changing a lead ----
  // Who an automatically created task belongs to — the same default the task
  // form uses (Ofer, else whoever is signed in).
  const autoOwner = () => (owners.includes(DEFAULT_TASK_OWNER) ? DEFAULT_TASK_OWNER : myEmail);
  const tellAssignee = (task, lead) => {
    if (!task || !task.owner || String(task.owner).toLowerCase() === myEmail) return;
    notify("task_assigned", { to: task.owner, task_title: task.title, due: task.due, lead_id: String(lead.id), lead_name: lead.name || "" });
  };
  const sendFields = (id) => async (loads) => {
    const body = { id, ...Object.assign({}, ...loads.map((x) => x.fields)) };
    const tasks = loads.flatMap((x) => x.tasks), notes = loads.flatMap((x) => x.notes);
    if (tasks.length || notes.length) body._ops = { tasks, notes };
    const out = await callServer(API.update, body);
    if (out && out.ok === false) throw new Error(out.reason || "refused");
    // The lists as they are now on the server, with whatever others added.
    const merged = {};
    if (tasks.length && typeof out.tasks === "string") merged.tasks = out.tasks;
    if (notes.length && typeof out.summary === "string") merged.summary = out.summary;
    return merged;
  };
  // The one door for changing a lead's fields. `change` holds only what
  // changes; when it depends on the lead itself (adding to its tasks or notes)
  // it is a function of the lead, so that a retry works on the current lead.
  // opts: message — instead of the usual toast; quiet — no toast; tell — tasks
  // whose owners get a "task assigned" email once the save went through.
  const updateLead = async (id, change, opts = {}) => {
    const before = store.get(id);
    if (!before || !mayEdit()) return false;
    const asked = typeof change === "function" ? change(before) : change;
    // Keep next_call and the lead's call tasks in step (see syncCallFields).
    const sync = syncCallFields(before, asked, { owner: autoOwner(), title: taskTypesValue.label(CALL_TYPE) || "שיחה" });
    const wanted = { ...asked, ...sync.extra };
    const patch = {};
    Object.keys(wanted).forEach((k) => {
      if (String(wanted[k] == null ? "" : wanted[k]) !== String(before[k] == null ? "" : before[k])) patch[k] = wanted[k];
    });
    if (!Object.keys(patch).length) return true;
    const { tasks, summary, ...fields } = patch;
    const load = {
      fields,
      tasks: tasks === undefined ? [] : taskOps(parseTasks(before), parseTasks(patch)),
      notes: summary === undefined ? [] : noteOps(before.summary, summary),
    };
    try {
      await store.save(id, patch, { merge: "fields", load, send: sendFields(String(id)) });
    } catch (e) {
      flash(e && e.message === "not_found" ? "הליד כבר לא קיים במערכת, והשינוי לא נשמר" : "לא נשמר. השינוי לא הגיע לשרת", "err",
        e && e.message === "not_found" ? null : { label: "לנסות שוב", run: () => updateLead(id, change, opts) });
      return false;
    }
    const name = patch.name || before.name;
    (opts.tell || []).forEach((t) => tellAssignee(t, { id, name }));
    if (sync.created && !opts.tell) tellAssignee(sync.created, { id, name });
    if (!opts.quiet) {
      flash(opts.message || (sync.created ? `נשמר · נוצרה משימת שיחה ל-${sync.created.due}`
        : sync.extra.next_call !== undefined ? (sync.extra.next_call ? `נשמר · השיחה הבאה: ${sync.extra.next_call}` : "נשמר · אין שיחה הבאה") : "נשמר"), "ok", opts.action || null);
    }
    // Only when the lead actually moved to someone new. An edit that leaves the
    // owner untouched, or clears it, is not a handover worth an email.
    const newOwner = String(patch.owner || "").trim().toLowerCase();
    if (newOwner && newOwner !== String(before.owner || "").trim().toLowerCase()) {
      notify("owner_changed", { to: newOwner, lead_id: String(id), lead_name: name || "", campaign: patch.campaign || before.campaign || "", amount: patch.amount || before.amount || "" });
    }
    return true;
  };
  const changeTasks = (id, fn, opts) => updateLead(id, (l) => ({ tasks: JSON.stringify(fn(parseTasks(l))) }), opts);
  const toggleTask = (lead, taskId) => changeTasks(lead.id, (ts) => ts.map((t) => (t.id === taskId
    ? { ...t, done: !t.done, done_at: !t.done ? todayStr() : "" } : t)));
  const snoozeToast = (due) => `נדחה ל${fmtDay(parseDMY(due))}`;
  const snoozeTask = (lead, taskId, days = 1) => {
    const t = parseTasks(lead).find((x) => x.id === taskId);
    if (!t) return;
    const due = snoozed(t.due, days);
    changeTasks(lead.id, (ts) => ts.map((x) => (x.id === taskId ? { ...x, due } : x)), { message: snoozeToast(due) });
  };
  const snoozeCall = (lead, days = 1) => {
    const due = snoozed(lead.next_call, days);
    updateLead(lead.id, { next_call: due }, { message: snoozeToast(due) });
  };

  // ---- Moving a lead between stages ----
  // Four stages need something on the way in, and open a window first: when to
  // follow up, what the investor is about to receive, why it didn't work out.
  const moveLead = (id, stage) => {
    const lead = store.get(id);
    if (!lead || lead.stage === stage || !mayEdit()) return;
    if (stage === "future") setPrompt({ kind: "follow", id: lead.id });
    else if (stage === "interested") setPrompt({ kind: "journey", id: lead.id });
    else if (stage === "lost") setPrompt({ kind: "lost", id: lead.id });
    else commitMove(lead.id, stage);
  };
  // Performs the move. opts:
  //   fields  — saved on the lead together with the move
  //   journey — { start: true } sends the investor the first email;
  //             { resume: n } sends email n again, with a reminder on top;
  //             left out, the move sends the investor nothing
  //   since   — the stage date to write (undo puts the old one back)
  const recentMoves = useRef({});
  // The page's own copy of the history, until the server's is read again.
  const noteMove = (lead, from, to) => setStatsData((d) => ({ ...d, events: d.events.concat([{ event_id: `${Date.now()}-${lead.id}`, lead_id: String(lead.id), lead_name: lead.name || "", from_stage: from, to_stage: to, changed_at: todayStr(), changed_by: (session && session.email) || "" }]) }));
  const commitMove = async (id, stage, { fields = {}, journey = null, since = "", message = "", undo = true } = {}) => {
    const before = store.get(id);
    if (!before || !mayEdit()) return false;
    const from = before.stage || "";
    const patch = { ...fields, stage };
    if (from !== stage) patch.stage_since = since || todayStr();
    const body = {
      id: String(id), stage, from_stage: from, name: patch.name || before.name || "", changed_by: (session && session.email) || "",
      stage_since: patch.stage_since || before.stage_since || "", fields, start_journey: !!journey,
    };
    if (journey && journey.resume) {
      body.resume_stage = journey.resume;
      patch.journey_stage = journey.resume;
    } else if (journey) {
      Object.assign(patch, { journey_stage: 1, journey_done: 0 });
      Object.assign(body, { journey_stage: 0, journey_done: 0 });
    }
    const label = stageOf(stage).label;
    let unsent = "";
    if (journey) flash(`שולח מייל ל${dash(before.name)}…`, "busy");
    try {
      await store.save(id, patch, { send: async () => {
        const out = await callServer(API.stage, body);
        if (out && out.ok === false) throw new Error(out.reason || "refused");
        if (!out || out.mail !== false) return {};
        // The lead moved but nothing reached the investor, so the journey stays
        // where it was.
        unsent = out.reason || "failed";
        return { journey_stage: before.journey_stage || 0, journey_done: before.journey_done || 0 };
      } });
    } catch (e) {
      const gone = !!e && e.message === "not_found";
      // With an email involved, no answer doesn't mean it didn't go out. Trying
      // again is safe: the server doesn't send the same email twice.
      flash(gone ? "הליד כבר לא קיים במערכת" : journey ? "לא הגיעה תשובה מהשרת. אפשר לנסות שוב, והמייל לא יישלח פעמיים" : "השלב לא נשמר, והליד חזר למקומו", "err",
        gone ? null : { label: "לנסות שוב", run: () => commitMove(id, stage, { fields, journey, since, message, undo }) });
      if (gone || journey) loadLeads(true);
      return false;
    }
    if (from !== stage) {
      noteMove(before, from, stage);
      const EVENT = { interested: "lead_interested", closed: "lead_closed", lost: "lead_lost" };
      if (EVENT[stage] && !since) notify(EVENT[stage], { lead_id: String(id), lead_name: before.name || "", campaign: before.campaign || "", amount: patch.amount || before.amount || "", reason: fields.lost_reason || "" });
      if (stage === "closed" || from === "closed") {
        // Leave the undo window time to pass before the referral-fee rule looks.
        recentMoves.current[id] = Date.now();
        setTimeout(() => loadLeads(true), RECENT_MOVE_MS + 500);
      }
    }
    if (unsent) {
      flash(`${from !== stage ? `הליד עבר ל"${label}", אבל המייל` : "המייל"} לא נשלח${unsent === "no_email" ? ". כתובת המייל לא תקינה" : ""}`, "err",
        { label: "לנסות שוב", run: () => setPrompt({ kind: "journey", id }) });
      return true;
    }
    const back = !journey && undo && from !== stage
      ? { label: "בטל", run: () => commitMove(id, from, { undo: false, since: before.stage_since || before.created_at || "", message: `הליד חזר ל"${stageOf(from).label}"`,
          fields: Object.fromEntries(Object.keys(fields).map((k) => [k, before[k] == null ? "" : before[k]])) }) } : null;
    if (message !== null) flash(message || `הליד עבר ל"${label}"`, "ok", back);
    return true;
  };
  // Into "מתלבט", with the date to come back to the lead. The date goes through
  // updateLead, which also creates or moves the lead's call task.
  const moveToFollowUp = async (id, date) => {
    setPrompt(null);
    if (!parseDMY(date)) return;
    if (await commitMove(id, "future", { message: null })) {
      await updateLead(id, { next_call: date }, { message: `הליד עבר ל"${stageOf("future").label}" · לחזור אליו ב${fmtDay(parseDMY(date))}` });
    }
  };
  // Email n to an investor whose journey is under way; `again` sends the last one
  // once more, unchanged. The answer comes when the email is really on its way.
  const sendJourneyStep = async (lead, n, again = false) => {
    setPrompt(null);
    if (!mayEdit()) return;
    const patch = again ? {} : { journey_stage: n, journey_done: Math.max(Number(lead.journey_done) || 0, stepBefore(n)) };
    const closes = !again && n === 4 && lead.stage !== "closed";
    if (closes) Object.assign(patch, { stage: "closed", stage_since: todayStr() });
    flash(`שולח מייל ל${dash(lead.name)}…`, "busy");
    try {
      await store.save(lead.id, patch, { send: async () => { await askServer(API.journeySend, { id: lead.id, stage: n, by: (session && session.email) || "", ...(again ? { again: true } : {}) }); } });
      if (closes) noteMove(lead, lead.stage || "", "closed");
      flash(closes ? `נשלח ל${dash(lead.name)} אישור שהכסף התקבל, והליד עבר ל"סגר"`
        : n === JOURNEY_LAST && !again ? `המייל האחרון נשלח ל${dash(lead.name)}, והליווי הסתיים`
        : `המייל של שלב ${stepNo(n)} נשלח ${again ? "שוב " : ""}ל${dash(lead.name)}`);
    } catch (e) {
      const why = (e && e.message) || "";
      const known = {
        already_sent: again ? "המייל הזה נשלח ממש עכשיו, ולא נשלח שוב" : "המייל הזה כבר נשלח קודם, ולא נשלח שוב",
        not_next: "הליווי כבר נמצא בשלב אחר, ולא נשלח כלום. הרשימה מתעדכנת",
        no_email: "לא נשלח כלום. לליד אין כתובת מייל תקינה",
        not_found: "הליד כבר לא קיים במערכת",
      }[why];
      if (known) flash(known, why === "already_sent" ? "ok" : "err");
      else if (why === "not_started") flash("לא נמצא ליווי פתוח לליד הזה, ולא נשלח כלום", "err", { label: "לפתוח ליווי", run: () => setPrompt({ kind: "journey", id: lead.id }) });
      else if (why === "failed") flash("המייל לא נשלח, ושום דבר לא השתנה", "err", { label: "לנסות שוב", run: () => sendJourneyStep(lead, n, again) });
      else flash("לא הגיעה תשובה מהשרת. אפשר לנסות שוב, והמייל לא יישלח פעמיים", "err", { label: "לנסות שוב", run: () => sendJourneyStep(lead, n, again) });
    }
    // A lead that just closed may open a referral-fee task, with a message of
    // its own; let this one be read first.
    setTimeout(() => loadLeads(true), closes ? 4000 : 0);
  };

  // The call summary: one save for what used to be four separate actions.
  const saveCallSummary = async (id, { answered, note, next, stage, reason }) => {
    setPrompt(null);
    const said = note.trim();
    const text = answered ? said : (said ? `אין מענה. ${said}` : "אין מענה");
    const lead = store.get(id);
    if (!lead) return;
    const ok = await updateLead(id, (l) => {
      const out = {};
      if (text) out.summary = withNote(l.summary, newNote(text, myName));
      if (answered) {
        // The call took place: its task is done, and the next one is a new task.
        out.last_contact = todayStr();
        out.next_call = next;
        const kept = parseTasks(l).map((t) => (isOpenCall(t) && (t.due === l.next_call || parseDMY(t.due) <= startOfToday()) ? { ...t, done: true, done_at: todayStr() } : t));
        if (next) kept.push({ id: newTaskId(), title: taskTypesValue.label(CALL_TYPE) || "שיחה", type: CALL_TYPE, due: next, owner: l.owner || autoOwner(), done: false, created_at: todayStr(), auto: true });
        out.tasks = JSON.stringify(kept);
      } else if (next) {
        out.next_call = next; // nobody answered: the same call moves to its new day
      }
      return out;
    }, { message: next ? `נשמר · השיחה הבאה ב${fmtDay(parseDMY(next))}` : "סיכום השיחה נשמר" });
    if (!ok || !stage || stage === lead.stage) return;
    if (stage === "interested") moveLead(id, stage);
    else if (stage === "lost") commitMove(id, stage, { fields: { lost_reason: reason || "" } });
    else commitMove(id, stage);
  };

  // add lead → POST /crm/lead/add
  const addLead = async (form) => {
    if (!mayEdit()) return false;
    const sync = syncCallFields({ ...form, next_call: "", tasks: "" }, { next_call: form.next_call || "" }, { owner: form.owner || autoOwner(), title: taskTypesValue.label(CALL_TYPE) || "שיחה" });
    const toJourney = form.stage === "interested";
    const row = { ...form, ...sync.extra, stage: form.stage || "new", stage_since: todayStr() };
    let created;
    try {
      created = await callServer(API.add, row);
      if (!created || !created.id) throw new Error("no id");
    } catch {
      flash("הליד לא נשמר. הפרטים נשארו בטופס", "err");
      return false;
    }
    const lead = { ...row, ...created, id: String(created.id) };
    store.add(lead);
    closeWindow();
    flash(`${lead.name} נוסף לרשימה`);
    notify("lead_new", { lead_id: lead.id, lead_name: form.name, campaign: form.campaign, amount: form.amount });
    tellAssignee(sync.created, lead);
    if (toJourney) setPrompt({ kind: "journey", id: lead.id });
    return true;
  };

  // delete lead → POST /crm/lead/delete. The whole row is kept in the "Deleted"
  // tab, so a deletion can always be undone from the recycle bin.
  const deleteLead = async (lead, reason) => {
    setPrompt(null);
    if (routeRef.current.lead === lead.id) closeWindow();
    const row = store.remove(lead.id);
    try {
      await askServer(API.delete, { id: lead.id, reason: reason || "", deleted_by: (session && session.email) || "" });
      flash(`${lead.name} עבר לסל המחזור`);
      notify("lead_deleted", { lead_name: lead.name });
    } catch {
      if (row) store.putBack(row);
      flash("המחיקה נכשלה, והליד נשאר", "err");
    }
  };
  const restoreLead = async (row) => {
    try {
      await askServer(API.restore, { id: row.id, restored_by: (session && session.email) || "" });
      await loadLeads(true);
      flash(`${row.name || "הליד"} חזר לרשימה`);
      return true;
    } catch {
      flash("השחזור נכשל, והליד נשאר בסל המחזור", "err");
      return false;
    }
  };
  // Renaming a campaign has to reach every lead that carries the old name:
  // leads store the campaign as plain text.
  const renameCampaignOnLeads = async (oldName, newName) => {
    const affected = leads.filter((l) => sameName(l.campaign, oldName) && l.campaign !== newName);
    const done = await Promise.all(affected.map((l) => store.save(l.id, { campaign: newName },
      { merge: "fields", load: { fields: { campaign: newName }, tasks: [], notes: [] }, send: sendFields(l.id) }).then(() => true, () => false)));
    const failed = done.filter((ok) => !ok).length;
    return { moved: affected.length - failed, failed };
  };
  // Leads whose campaign was typed by hand move to one from the list. The name
  // they had stays on the lead as a note.
  const moveLeadsToCampaign = async (oldName, newName) => {
    const affected = leads.filter((l) => sameName(l.campaign, oldName));
    let failed = 0;
    for (const l of affected) {
      const note = newNote(`קמפיין קודם: ${String(l.campaign).trim()}`, myName);
      const ok = await updateLead(l.id, (cur) => ({ campaign: newName, summary: withNote(cur.summary, note) }), { quiet: true });
      if (!ok) failed += 1;
    }
    return { moved: affected.length - failed, failed };
  };

  // ---- Referral fee ----
  // When a lead closes, by hand or because the investor's money arrived, the
  // mark beside the referrer's name decides (see feeTasks). Runs on fresh server
  // data only, and once per lead and state in a session.
  const feeHandled = useRef(new Set());
  useEffect(() => {
    if (!serverTick || !canEdit) return;
    shown.forEach((l) => {
      if (Date.now() - (recentMoves.current[l.id] || 0) < RECENT_MOVE_MS) return; // still undoable
      const key = `${l.id}:${l.stage}:${feeMark(l)}`;
      if (feeHandled.current.has(key) || !feeTasks(l, autoOwner())) return;
      feeHandled.current.add(key);
      const added = feeTasks(l, autoOwner()).filter((t) => !parseTasks(l).some((x) => x.id === t.id));
      changeTasks(l.id, (ts) => feeTasks({ ...l, tasks: JSON.stringify(ts) }, autoOwner()) || ts, {
        tell: added,
        message: !added.length ? `המשימה של דמי ההפניה עודכנה אצל ${l.name}`
          : added[0].ask ? `${l.name} סגר · ${ownerLabel(added[0].owner, userRows)} קיבל משימה להחליט אם מגיעים דמי הפניה`
          : `${l.name} סגר · נפתחה ל${ownerLabel(added[0].owner, userRows)} משימת תשלום דמי הפניה`,
      });
    });
  }, [serverTick, canEdit]); // eslint-disable-line react-hooks/exhaustive-deps
  // The mark itself, set beside the referrer's name or straight from the task.
  const setFeeMark = (lead, mark) => {
    const next = feeTasks({ ...lead, referral_fee: mark }, autoOwner());
    const added = next ? next.filter((t) => !parseTasks(lead).some((x) => x.id === t.id)) : [];
    return updateLead(lead.id, (l) => {
      const ts = feeTasks({ ...l, stage_since: lead.stage_since, referral_fee: mark }, autoOwner());
      return ts ? { referral_fee: mark, tasks: JSON.stringify(ts) } : { referral_fee: mark };
    }, {
      tell: added,
      message: added.length ? `נשמר · נפתחה משימת תשלום ל${ownerLabel(added[0].owner, userRows)}`
        : mark === FEE_YES ? "נשמר · משימת תשלום תיפתח כשהליד יסגור" : mark === FEE_NO ? "נשמר · לא מגיעים דמי הפניה" : "נשמר · עוד לא הוחלט",
    });
  };

  if (!session) {
    return <LoginScreen onCredential={handleGoogleCredential} error={authError} checking={authChecking} />;
  }
  if (access === "denied" || access === "error") {
    return <NoAccess kind={access} email={session.email} onRetry={() => { loadUsers(); loadLeads(); }} onSignOut={signOut} />;
  }

  const ready = access === "ok" && status === "ready";
  const promptLead = prompt && prompt.id ? shown.find((l) => l.id === prompt.id) : null;
  const work = { onOpen: openLead, onToggle: toggleTask, onSnoozeTask: snoozeTask, onSnoozeCall: snoozeCall, onSummary: (l) => mayEdit() && setPrompt({ kind: "summary", id: l.id }), onFee: setFeeMark };
  const nav = [
    { id: "dashboard", label: "היום שלי", icon: LayoutDashboard },
    { id: "pipeline", label: "לידים", icon: Users },
    { id: "tasks", label: "משימות", icon: ClipboardCheck },
    { id: "journey", label: "ליווי משקיעים", short: "ליווי", icon: Target },
    { id: "stats", label: "נתונים", icon: BarChart3 },
    { id: "campaigns", label: "קמפיינים", icon: Megaphone, admin: true },
    { id: "notifications", label: "התראות", icon: Bell },
    { id: "users", label: "משתמשים", icon: UserCog, admin: true },
  ].filter((n) => !n.admin || isAdmin);
  const mainNav = nav.slice(0, 4), moreNav = nav.slice(4);
  const allowed = nav.some((n) => n.id === view);
  const calls = [
    stats.callsLate > 0 && { text: isMobile ? stats.callsLate : `${stats.callsLate} באיחור`, title: `${countOf(stats.callsLate, "שיחה אחת", "שיחות")} באיחור`, bad: true },
    stats.callsToday > 0 && { text: isMobile ? stats.callsToday : `${stats.callsToday} להיום`, title: `${countOf(stats.callsToday, "שיחה אחת", "שיחות")} להיום` },
  ].filter(Boolean);

  return (
    <CampaignsCtx.Provider value={campaignsValue}>
    <StatsCtx.Provider value={statsValue}>
    <UsersCtx.Provider value={usersValue}>
    <TaskTypesCtx.Provider value={taskTypesValue}>
    <div dir="rtl" style={{ ...styles.app, ...(isMobile ? styles.appMobile : {}) }}>
      <style>{css}</style>

      {!isMobile && (
        <aside style={styles.sidebar}>
          <div style={styles.brand}>
            <div style={styles.brandLogoWrap}><img src="/Logo.jpg" alt="Kappa Real Estate Investments" style={styles.brandLogoImg} /></div>
          </div>
          <nav style={styles.nav}>
            {nav.map((n) => <NavItem key={n.id} icon={<n.icon size={19} />} label={n.label} active={view === n.id} onClick={() => setView(n.id)} />)}
          </nav>
          <div style={styles.sidebarFoot}>
            {canEdit && <button style={styles.addBtn} onClick={() => goTo({ add: true })}><Plus size={18} /> ליד חדש</button>}
          </div>
        </aside>
      )}

      <main style={{ ...styles.main, ...(isMobile ? styles.mainMobile : {}) }}>
        <header style={{ ...styles.topbar, ...(isMobile ? styles.topbarMobile : {}) }}>
          <SearchBox query={query} onQuery={setQuery} results={view === "pipeline" ? null : matches} onOpen={openLead} isMobile={isMobile} />
          <button style={styles.refreshBtn} onClick={refresh} title="רענן" aria-label="רענן">
            <RefreshCw size={16} className={refreshing || status === "loading" ? "spin" : ""} />
          </button>
          {isAdmin && !isMobile && (
            <button style={styles.refreshBtn} onClick={() => setBinOpen(true)} title="סל המחזור" aria-label="סל המחזור">
              <Archive size={16} />
            </button>
          )}
          {ready && calls.length > 0 && (
            <button style={{ ...styles.dueBadge, ...(isMobile ? styles.dueBadgeMobile : {}) }} onClick={() => setView("dashboard")} title={calls.map((c) => c.title).join(", ")} aria-label={calls.map((c) => c.title).join(", ")}>
              <Phone size={15} />
              {calls.map((c) => <span key={c.title} style={{ ...styles.dueBadgePart, ...(c.bad ? styles.dueBadgeLate : {}) }}>{c.text}</span>)}
            </button>
          )}
          <div style={styles.userChip} title={session.email}>
            {session.picture
              ? <img src={session.picture} alt={session.name} style={styles.userAvatarImg} referrerPolicy="no-referrer" />
              : <div style={styles.userAvatarFallback}>{initials(session.name)}</div>}
            {!isMobile && <span style={styles.userChipName}>{session.name}</span>}
            {!isMobile && (
              <button style={styles.userSignOutBtn} onClick={signOut} title="התנתק" aria-label="התנתק">
                <LogOut size={15} />
              </button>
            )}
          </div>
        </header>

        <div ref={page} data-page="1" style={{ ...styles.content, ...(isMobile ? styles.contentMobile : {}) }}>
          {status !== "error" && !ready && <Loading />}
          {status === "error" && <ErrorState onRetry={() => loadLeads()} />}
          {ready && !canEdit && (
            <div style={styles.dupBox}>
              <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>הרשאת צפייה בלבד.</strong>
                <div style={styles.dupRow}>אפשר לראות את כל הנתונים, אבל לא לשנות אותם. מנהל המערכת יכול לשנות את ההרשאה.</div>
              </div>
            </div>
          )}
          {ready && !allowed && (
            <div style={styles.centerState}><Lock size={34} color="#94A3B8" /><p style={styles.stateText}>המסך הזה פתוח למנהלים בלבד.</p></div>
          )}
          {ready && view === "dashboard" && <Today leads={shown} stats={stats} session={session} name={myName} work={work} onNumber={openNumber} onStats={() => setView("stats")} isMobile={isMobile} />}
          {ready && view === "pipeline" && (
            <Pipeline leads={pipelineFiltered} allLeads={shown} mode={leadsMode} setMode={setLeadsMode} onOpen={openLead} onSave={updateLead} canEdit={canEdit} onMove={moveLead}
              dragId={dragId} setDragId={setDragId} isMobile={isMobile} filters={pf} onFiltersChange={setPf} work={work} />
          )}
          {ready && view === "tasks" && <TasksBoard leads={shown} session={session} work={work} flash={flash} isMobile={isMobile} />}
          {ready && view === "journey" && (
            <JourneyBoard leads={shown.filter(inJourney)} onOpen={openLead} canEdit={canEdit}
              onStart={(l) => setPrompt({ kind: "journey", id: l.id })} onSend={(l, n) => setPrompt({ kind: "send", id: l.id, n })} onAgain={(l, n) => setPrompt({ kind: "again", id: l.id, n })}
              onFinish={(l) => updateLead(l.id, { journey_stage: JOURNEY_LAST, journey_done: JOURNEY_LAST - 1 }, {
                message: `הליווי של ${l.name} סומן כהסתיים`,
                action: { label: "בטל", run: () => updateLead(l.id, { journey_stage: l.journey_stage, journey_done: l.journey_done }, { message: "הליווי חזר לרשימה" }) },
              })} />
          )}
          {ready && view === "stats" && <StatsScreen leads={shown} />}
          {ready && view === "notifications" && <NotificationsScreen session={session} flash={flash} />}
          {ready && view === "users" && isAdmin && <UsersAdmin session={session} flash={flash} leads={shown} />}
          {ready && view === "campaigns" && isAdmin && <CampaignsAdmin leads={shown} session={session} flash={flash} onRenameLeads={renameCampaignOnLeads} onMoveLeads={moveLeadsToCampaign} />}
        </div>
      </main>

      {isMobile && (
        <>
          {canEdit && !moreOpen && (
            <button style={styles.fab} onClick={() => goTo({ add: true })} aria-label="ליד חדש"><Plus size={26} /></button>
          )}
          {moreOpen && (
            <div style={styles.moreBack} onClick={() => setMoreOpen(false)}>
              <div style={styles.moreSheet} role="menu" onClick={(e) => e.stopPropagation()}>
                {moreNav.map((n) => (
                  <button key={n.id} role="menuitem" style={{ ...styles.moreItem, ...(view === n.id ? styles.moreItemOn : {}) }} onClick={() => setView(n.id)}><n.icon size={20} /> {n.label}</button>
                ))}
                {isAdmin && <button role="menuitem" style={styles.moreItem} onClick={() => { setMoreOpen(false); setBinOpen(true); }}><Archive size={20} /> סל המחזור</button>}
                <button role="menuitem" style={styles.moreItem} onClick={signOut}><LogOut size={20} /> התנתקות</button>
              </div>
            </div>
          )}
          <nav style={styles.bottomNav}>
            {mainNav.map((n) => <BottomNavItem key={n.id} icon={<n.icon size={22} />} label={n.short || n.label} active={!moreOpen && view === n.id} onClick={() => setView(n.id)} />)}
            <BottomNavItem icon={<MoreHorizontal size={22} />} label="עוד" active={moreOpen || moreNav.some((n) => n.id === view)} onClick={() => setMoreOpen((v) => !v)} />
          </nav>
        </>
      )}

      {ready && selected && (
        <LeadDrawer key={selected.id} lead={selected} onClose={closeWindow} guard={leaveGuard}
          onMove={(s) => moveLead(selected.id, s)} onSave={updateLead} onChangeTasks={changeTasks}
          onRequestDelete={() => setPrompt({ kind: "delete", id: selected.id })} onOpenJourney={() => setView("journey")}
          session={session} myName={myName} owners={owners} work={work} flash={flash} />
      )}
      {ready && route.add && canEdit && (
        <AddLead onClose={closeWindow} guard={leaveGuard} onSave={addLead} leads={shown} session={session} owners={owners} myName={myName}
          onOpenLead={(l) => goTo({ lead: l.id }, { replace: true })} />
      )}

      {promptLead && prompt.kind === "journey" && (
        <JourneyPrompt lead={promptLead} onCancel={() => setPrompt(null)}
          onConfirm={(fields, journey) => {
            setPrompt(null);
            commitMove(promptLead.id, "interested", { fields, journey, message: journey
              ? `נשלח מייל ל${dash(promptLead.name)}, והליווי ${journey.resume ? "ממשיך" : "התחיל"}` : `הליד עבר ל"${stageOf("interested").label}". לא נשלח מייל` });
          }} />
      )}
      {promptLead && prompt.kind === "send" && (
        <JourneySendPrompt lead={promptLead} n={prompt.n} onCancel={() => setPrompt(null)} onConfirm={() => sendJourneyStep(promptLead, prompt.n)} />
      )}
      {promptLead && prompt.kind === "again" && (
        <JourneyAgainPrompt lead={promptLead} n={prompt.n} onCancel={() => setPrompt(null)} onConfirm={() => sendJourneyStep(promptLead, prompt.n, true)} />
      )}
      {promptLead && prompt.kind === "follow" && (
        <FollowUpPrompt lead={promptLead} onCancel={() => setPrompt(null)} onConfirm={(date) => moveToFollowUp(promptLead.id, date)} />
      )}
      {promptLead && prompt.kind === "lost" && (
        <LostPrompt lead={promptLead} onCancel={() => setPrompt(null)}
          onConfirm={(reason) => { setPrompt(null); commitMove(promptLead.id, "lost", { fields: { lost_reason: reason } }); }} />
      )}
      {promptLead && prompt.kind === "summary" && (
        <CallSummary lead={promptLead} onCancel={() => setPrompt(null)} onSave={(v) => saveCallSummary(promptLead.id, v)} />
      )}
      {promptLead && prompt.kind === "delete" && (
        <DeleteConfirm lead={promptLead} onCancel={() => setPrompt(null)} onConfirm={deleteLead} />
      )}
      {binOpen && <DeletedBin onClose={() => setBinOpen(false)} onRestore={restoreLead} />}
      {toast && (
        <div role="status" style={{ ...styles.toast, ...(isMobile ? styles.toastMobile : {}), background: toast.kind === "err" ? "#B91C1C" : KAPPA.ink }}>
          {toast.kind === "err" ? <AlertCircle size={17} style={{ flexShrink: 0 }} />
            : toast.kind === "busy" ? <RefreshCw size={17} className="spin" style={{ flexShrink: 0 }} /> : <CheckCircle2 size={17} style={{ flexShrink: 0 }} />}
          <span>{toast.msg}</span>
          {toast.action && (
            <button style={styles.toastAction} onClick={() => { const run = toast.action.run; setToast(null); run(); }}>{toast.action.label}</button>
          )}
        </div>
      )}
    </div>
    </TaskTypesCtx.Provider>
    </UsersCtx.Provider>
    </StatsCtx.Provider>
    </CampaignsCtx.Provider>
  );
}

// ============ Search and filters ============
// One search for every screen: name, phone, email, referrer, second contact and
// the notes themselves. Digits are compared without dashes or country code.
function searchLeads(leads, query) {
  const q = normText(query);
  if (!q) return leads;
  const digits = normPhone(query);
  return leads.filter((l) => {
    if ([l.name, l.email, l.referrer, l.phone, l.contact2_name, l.contact2_phone, l.summary].some((v) => normText(v).includes(q))) return true;
    return digits.length >= 3 && (normPhone(l.phone).includes(digits) || normPhone(l.contact2_phone).includes(digits));
  });
}
const isoDay = (s) => (DATE_COMPLETE.test(String(s || "")) ? parseDMY(isoToDMY(s)) : null);
function filterLeads(leads, f) {
  const between = (value, from, to) => {
    if (!from && !to) return true;
    const d = parseDMY(value);
    return !!d && !(from && d < from) && !(to && d > to);
  };
  const cf = isoDay(f.createdFrom), ct = isoDay(f.createdTo), df = isoDay(f.dateFrom), dt = isoDay(f.dateTo);
  return leads.filter((l) => (!f.stages.length || f.stages.includes(l.stage))
    && (!f.campaigns.length || f.campaigns.includes(campaignKey(l)))
    && (!f.stuck || isStuck(l))
    && between(l.created_at, cf, ct) && between(l[f.dateField], df, dt));
}
// The line of a note that holds what was searched for, so the result says why
// it's there. Empty when the match is in the name, phone and the like.
function noteHit(lead, query) {
  const q = normText(query);
  if (!q || [lead.name, lead.email, lead.referrer, lead.phone, lead.contact2_name].some((v) => normText(v).includes(q))) return "";
  const line = String(lead.summary || "").split("\n").reverse().find((x) => normText(x).includes(q));
  return line ? line.replace(NOTE_STAMP, "").trim() : "";
}
function SearchBox({ query, onQuery, results, onOpen, isMobile }) {
  const [open, setOpen] = useState(false);
  const wrap = useRef(null), input = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const away = (e) => { if (wrap.current && !wrap.current.contains(e.target)) setOpen(false); };
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);
  const list = results && query.trim() ? results.slice(0, 8) : null;
  const pick = (l) => { setOpen(false); onQuery(""); onOpen(l); };
  return (
    <div style={styles.searchWrap} ref={wrap}>
      <Search size={18} color={KAPPA.sub} style={{ flexShrink: 0 }} />
      <input ref={input} style={styles.search} type="search" enterKeyHint="search" aria-label="חיפוש ליד" placeholder={isMobile ? "חיפוש ליד" : "חיפוש ליד: שם, טלפון, מייל, מפנה או הערה"} value={query}
        onFocus={() => setOpen(true)}
        onChange={(e) => { onQuery(e.target.value); setOpen(true); }}
        onKeyDown={(e) => {
          if (e.key === "Escape" && query) { e.stopPropagation(); onQuery(""); }
          if (e.key === "Enter" && list && list.length) { e.preventDefault(); pick(list[0]); }
        }} />
      {query && (
        <button className="search-clear" style={styles.searchClear} onClick={() => { onQuery(""); if (input.current) input.current.focus(); }} title="נקה חיפוש" aria-label="נקה חיפוש">
          <X size={15} />
        </button>
      )}
      {open && list && (
        <div style={styles.searchPanel} role="listbox" aria-label="לידים מתאימים">
          {!list.length && <div style={styles.searchEmpty}>אין ליד שמתאים ל"{query.trim()}"</div>}
          {list.map((l) => {
            const st = stageOf(l.stage), hit = noteHit(l, query);
            return (
              <button key={l.id} role="option" aria-selected="false" className="row-btn" style={styles.searchRow} onClick={() => pick(l)}>
                <span style={{ flex: 1, minWidth: 0 }}>
                  <span style={styles.searchName}>{l.name}</span>
                  <span style={styles.searchMeta}>{hit ? `בהערות: ${hit}` : l.phone ? <bdi dir="ltr">{fmtPhone(l.phone)}</bdi> : (l.email || l.campaign || "")}</span>
                </span>
                <StageChip stage={st} />
              </button>
            );
          })}
          {results.length > list.length && <div style={styles.searchEmpty}>ועוד {results.length - list.length}. כדאי לדייק את החיפוש</div>}
        </div>
      )}
    </div>
  );
}
const StageChip = ({ stage }) => <span style={{ ...styles.stageChip, background: stage.soft, color: stage.text || stage.color }}>{stage.label}</span>;
// "לדניאל" but "ל-David": a Hebrew name takes the preposition directly.
const dash = (name) => { const n = String(name || "").trim(); return !n ? "ליד" : /^[א-ת]/.test(n) ? n : `-${n}`; };

// ============ Windows ============
// The frame of every small window: title, close button, Esc, and a body that
// scrolls when the screen is short.
function Dialog({ title, sub, onClose, children, busy, width }) {
  const box = useRef(null);
  const close = useRef(onClose);
  close.current = busy ? () => {} : onClose;
  useEffect(() => {
    // Before anyone else: Esc closes the top window only, not the card under it.
    const onKey = (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); close.current(); } };
    window.addEventListener("keydown", onKey, true);
    const had = document.activeElement;
    if (box.current && !box.current.contains(document.activeElement)) box.current.focus();
    return () => { window.removeEventListener("keydown", onKey, true); if (had && had.focus) try { had.focus({ preventScroll: true }); } catch { /* gone */ } };
  }, []);
  return (
    <div style={styles.dialogBack} onClick={() => close.current()}>
      <div ref={box} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} style={{ ...styles.dialogBox, ...(width ? { maxWidth: width } : {}) }} onClick={(e) => e.stopPropagation()}>
        <div style={styles.dialogHead}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h3 style={styles.dialogTitle}>{title}</h3>
            {sub && <div style={styles.dialogSub}>{sub}</div>}
          </div>
          <button type="button" style={styles.dialogX} onClick={() => close.current()} aria-label="סגור"><X size={20} /></button>
        </div>
        {children}
      </div>
    </div>
  );
}
const MainBtn = ({ children, disabled, ...rest }) => (
  <button type="button" {...rest} disabled={disabled} style={{ ...styles.mainBtn, ...(disabled ? styles.mainBtnOff : {}), ...(rest.style || {}) }}>{children}</button>
);
const SideBtn = ({ children, ...rest }) => <button type="button" {...rest} style={{ ...styles.sideBtn, ...(rest.style || {}) }}>{children}</button>;

const EMAIL_OK = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
// Before an investor gets the first email: what it will say, what is missing,
// and the choice between sending it and only moving the lead.
function JourneyPrompt({ lead, onCancel, onConfirm }) {
  const j = journeyState(lead);
  const already = lead.stage === "interested";
  const paused = j.state === "ours" || j.state === "theirs";
  const [email, setEmail] = useState("");
  const [total, setTotal] = useState("");
  const [track, setTrack] = useState("");
  const [compound, setCompound] = useState(false);
  const mix = parseInvestments(lead).filter((r) => r.track && Number(r.amount) > 0);
  const emailSaved = EMAIL_OK.test(String(lead.email || "").trim());
  const sum = Number(lead.amount) || investmentsTotal(mix);
  const typedSum = parseMoneyInput(total);
  const mixReady = mix.length > 0 || (!!track && (sum > 0 || typedSum > 0));
  const emailReady = emailSaved || EMAIL_OK.test(email.trim());
  const complete = mixReady && emailReady;
  const fields = () => {
    const out = {};
    if (!emailSaved && EMAIL_OK.test(email.trim())) out.email = email.trim();
    if (!mix.length && track && (sum > 0 || typedSum > 0)) {
      const amount = typedSum > 0 ? typedSum : sum;
      Object.assign(out, allocationPayload(allocationFromRows([{ track, amount, compound }], amount)));
    } else if (!mix.length && typedSum > 0) out.amount = typedSum;
    return out;
  };
  const go = (journey) => onConfirm(fields(), journey);
  const row = (ok, label, value, bad) => (
    <div style={styles.checkRow}>
      <span style={{ ...styles.checkDot, ...(ok ? {} : styles.checkDotBad) }}>{ok ? <CheckCircle2 size={17} /> : <AlertCircle size={17} />}</span>
      <span style={styles.checkLabel}>{label}</span>
      <span style={{ ...styles.checkValue, ...(ok ? {} : { color: "#B42318" }) }}>{ok ? value : bad}</span>
    </div>
  );
  return (
    <Dialog title={paused ? "המשך ליווי" : "התחלת ליווי"} sub={paused ? `${lead.name} · הליווי נעצר בשלב ${stepNo(j.sent)} מתוך ${JOURNEY_WAY.length}` : `${lead.name} · זה מה שהמשקיע יקבל`} onClose={onCancel}>
      {row(sum > 0 || typedSum > 0, "סכום", fmtMoney(sum || typedSum), "חסר")}
      {!sum && <input style={{ ...styles.input, marginBottom: 10 }} dir="ltr" inputMode="decimal" value={total} onChange={(e) => setTotal(e.target.value)} placeholder="$100,000" aria-label="סכום ההשקעה" />}
      {row(mix.length > 0 || !!track, "מסלול", mix.length ? mix.map((r) => <div key={r.track}><bdi>{r.track}</bdi>{mix.length > 1 ? ` · ${fmtMoney(r.amount)}` : ""}{r.compound ? ", ריבית דריבית" : ""}</div>) : `${track}${compound ? ", ריבית דריבית" : ""}`, "עוד לא נבחר")}
      {!mix.length && (
        <div style={{ marginBottom: 10 }}>
          <select style={styles.input} value={track} onChange={(e) => { setTrack(e.target.value); setCompound(false); }} aria-label="מסלול ההשקעה">
            <option value="">בחירת מסלול</option>
            {TRACKS.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          {isCompoundEligible(track) && (
            <label style={{ ...styles.invCompound, marginTop: 10 }}><input type="checkbox" checked={compound} onChange={(e) => setCompound(e.target.checked)} /><span>ריבית דריבית</span></label>
          )}
          <div style={styles.dialogNote}>כמה מסלולים? אפשר לחלק ביניהם בכרטיס הליד, בתמהיל ההשקעה.</div>
        </div>
      )}
      {row(emailReady, "מייל", <bdi dir="ltr">{emailSaved ? lead.email : email.trim()}</bdi>, "חסר. בלעדיו לא יישלח דבר")}
      {!emailSaved && <input style={{ ...styles.input, ...(emailReady ? {} : { borderColor: "#B42318" }) }} dir={email ? "ltr" : "rtl"} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="כתובת המייל של המשקיע" aria-label="כתובת המייל של המשקיע" />}
      <div style={styles.dialogBtns}>
        {paused ? (
          <>
            <MainBtn disabled={!complete} onClick={() => go({ resume: j.sent })}>להמשיך משלב {stepNo(j.sent)} ולשלוח שוב את המייל</MainBtn>
            <SideBtn disabled={!complete} style={complete ? {} : { opacity: 0.5 }} onClick={() => complete && go({ start: true })}>להתחיל מחדש מהמייל הראשון</SideBtn>
          </>
        ) : (
          <MainBtn disabled={!complete} onClick={() => go({ start: true })}>{already ? "שלח מייל והתחל ליווי" : "העבר שלב ושלח מייל"}</MainBtn>
        )}
        {!already && <SideBtn onClick={() => go(null)}>העבר שלב בלי לשלוח</SideBtn>}
      </div>
      <div style={{ ...styles.dialogNote, textAlign: "center" }}>
        {complete ? "המייל יוצא מעופר, וגם התשובות של המשקיע מגיעות אליו" : "כפתור השליחה נפתח כשכל הפרטים מלאים"}
      </div>
    </Dialog>
  );
}

// Before the next journey email leaves: that Kappa's part is really done.
function JourneySendPrompt({ lead, n, onCancel, onConfirm }) {
  const step = JOURNEY_SEND[n] || {};
  const j = journeyState(lead);
  const early = j.state === "theirs";
  return (
    <Dialog title={step.ask || "לשלוח את המייל הבא?"} sub={`${lead.name}${Number(lead.amount) ? ` · ${fmtMoney(lead.amount)}` : ""}`} onClose={onCancel}>
      <p style={styles.dialogText}>ברגע שתאשר, יישלח למשקיע מייל שמספר {step.tells}.</p>
      {early && (
        <div style={{ ...styles.dupBox, marginBottom: 4 }}>
          <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>המשקיע עוד לא אישר את שלב {stepNo(j.sent)}, "{JOURNEY[j.sent - 1]}". {n === JOURNEY_LAST ? "אפשר לשלוח גם בלי האישור שלו." : "אפשר להתקדם גם בלי האישור שלו, אם זה כבר נעשה."}</div>
        </div>
      )}
      <div style={styles.dialogBtns}>
        <MainBtn onClick={onConfirm}>{step.yes || `${step.button}, לשלוח מייל`}</MainBtn>
        <SideBtn onClick={onCancel}>עוד לא</SideBtn>
      </div>
    </Dialog>
  );
}

// The investor can't find the last email: the same one goes out once more.
function JourneyAgainPrompt({ lead, n, onCancel, onConfirm }) {
  return (
    <Dialog title="לשלוח שוב את המייל?" sub={`${lead.name} · שלב ${stepNo(n)} מתוך ${JOURNEY_WAY.length}, "${JOURNEY[n - 1]}"`} onClose={onCancel}>
      <p style={styles.dialogText}>אותו מייל, בלי שינוי, יישלח שוב אל <bdi dir="ltr">{lead.email}</bdi>.</p>
      <div style={styles.dialogBtns}>
        <MainBtn onClick={onConfirm}>לשלוח שוב</MainBtn>
        <SideBtn onClick={onCancel}>ביטול</SideBtn>
      </div>
    </Dialog>
  );
}

// Why it didn't work out, asked at the moment it happens. One tap is enough.
function LostPrompt({ lead, onCancel, onConfirm }) {
  return (
    <Dialog title={`למה ${lead.name} לא ממשיך?`} sub={`הליד יעבור ל"${stageOf("lost").label}"`} onClose={onCancel}>
      <ReasonPicker value="" onPick={onConfirm} />
      <div style={{ ...styles.dialogNote, textAlign: "center" }}>לחיצה על סיבה מעבירה את הליד. אפשר לשנות אותה אחר כך בכרטיס</div>
    </Dialog>
  );
}
function ReasonPicker({ value, onPick }) {
  return (
    <div style={styles.reasonGrid}>
      {LOST_REASONS.map((r) => (
        <button key={r} type="button" aria-pressed={value === r} onClick={() => onPick(r)} style={{ ...styles.reasonPick, ...(value === r ? styles.pillOn : {}) }}>{r}</button>
      ))}
    </div>
  );
}

// Asked when a lead moves into "מתלבט": when to come back to them.
const FOLLOW_UP_PICKS = [
  { label: "בעוד שבוע", days: 7 },
  { label: "בעוד שבועיים", days: 14 },
  { label: "בעוד חודש", months: 1 },
  { label: "בעוד 3 חודשים", months: 3 },
  { label: "בעוד שנה", months: 12 },
];
function followUpDate(pick) {
  const d = startOfToday();
  if (pick.days) d.setDate(d.getDate() + pick.days);
  if (pick.months) d.setMonth(d.getMonth() + pick.months);
  return fmtDMY(d);
}
// A row of ready dates plus a free one. The chosen free date shows as a pill too.
function DatePicks({ picks, value, onPick, allowNone }) {
  const [typing, setTyping] = useState(false);
  const known = picks.some((p) => followUpDate(p) === value);
  const d = parseDMY(value);
  return (
    <>
      <div style={styles.pillRow}>
        {picks.map((p) => {
          const v = followUpDate(p), on = v === value;
          return <button key={p.label} type="button" aria-pressed={on} onClick={() => { setTyping(false); onPick(v); }} style={{ ...styles.pill, ...(on ? styles.pillOn : {}) }}>{p.label}</button>;
        })}
        {!known && d && <button type="button" aria-pressed="true" onClick={() => setTyping(true)} style={{ ...styles.pill, ...styles.pillOn }}>{fmtDay(d)}</button>}
        <button type="button" onClick={() => setTyping(true)} style={styles.pill}>תאריך אחר</button>
        {allowNone && <button type="button" aria-pressed={value === NO_CALL} onClick={() => { setTyping(false); onPick(NO_CALL); }} style={{ ...styles.pill, ...(value === NO_CALL ? styles.pillOn : {}) }}>בלי שיחה נוספת</button>}
      </div>
      {typing && (
        <input type="date" dir="ltr" autoFocus style={{ ...styles.input, minHeight: 46, marginTop: 10 }} min={dmyToISO(todayStr())}
          defaultValue={dmyToISO(value)} aria-label="תאריך אחר"
          onChange={(e) => { const iso = e.target.value; if (DATE_COMPLETE.test(iso) && isoDay(iso) >= startOfToday()) onPick(isoToDMY(iso)); }} />
      )}
    </>
  );
}
const NO_CALL = "none";
function FollowUpPrompt({ lead, onCancel, onConfirm }) {
  const cur = parseDMY(lead.next_call);
  const [date, setDate] = useState(cur && cur >= startOfToday() ? fmtDMY(cur) : "");
  const d = parseDMY(date);
  return (
    <Dialog title={`מתי לחזור ל${dash(lead.name)}?`} sub={`כל ליד ב"${stageOf("future").label}" צריך מועד לשיחה הבאה`} onClose={onCancel}>
      <DatePicks picks={FOLLOW_UP_PICKS} value={date} onPick={setDate} />
      <div style={styles.dialogBtns}>
        <MainBtn disabled={!d} onClick={() => onConfirm(date)}>{d ? `העבר, ולחזור ב${fmtDay(d)}` : "בחר מועד"}</MainBtn>
      </div>
    </Dialog>
  );
}

// After a call: whether there was an answer, what was said, when to talk again
// and where the lead stands. One window, one save.
const CALL_PICKS = [{ label: "מחר", days: 1 }, { label: "בעוד שבוע", days: 7 }, { label: "בעוד חודש", months: 1 }];
function CallSummary({ lead, onCancel, onSave }) {
  const cur = parseDMY(lead.next_call);
  const ahead = cur && cur > startOfToday() ? fmtDMY(cur) : "";
  const [answered, setAnswered] = useState(true);
  const [note, setNote] = useState("");
  const [next, setNext] = useState(ahead);
  const [stage, setStage] = useState(lead.stage);
  const [reason, setReason] = useState(lead.lost_reason || "");
  const [leaving, setLeaving] = useState(false);
  const leavesPlay = stage === "lost" || stage === "closed";
  const missing = stage === "lost" && !reason ? "בחר סיבה"
    : !leavesPlay && !next ? "בחר מתי מדברים שוב"
    : stage === "future" && next === NO_CALL ? `ב"${stageOf("future").label}" צריך מועד לשיחה הבאה` : "";
  const setMode = (yes) => {
    setAnswered(yes);
    if (!yes && !next) setNext(followUpDate(CALL_PICKS[0]));
  };
  const close = () => { if (note.trim() && !leaving) setLeaving(true); else onCancel(); };
  return (
    <Dialog title="סיכום שיחה" sub={<>{lead.name}{lead.phone ? <> · <bdi dir="ltr">{fmtPhone(lead.phone)}</bdi></> : null}</>} onClose={close}>
      <div style={styles.segRow} role="radiogroup" aria-label="האם היה מענה">
        {[[true, "היה מענה"], [false, "אין מענה"]].map(([v, label]) => (
          <button key={label} type="button" role="radio" aria-checked={answered === v} onClick={() => setMode(v)} style={{ ...styles.segBtn, ...(answered === v ? styles.segBtnOn : {}) }}>{label}</button>
        ))}
      </div>
      <label style={styles.dialogLabel} htmlFor="call-note">{answered ? "מה נאמר" : "הערה, אם צריך"}</label>
      <textarea id="call-note" autoFocus style={{ ...styles.input, minHeight: answered ? 84 : 54, resize: "vertical", lineHeight: 1.5 }} value={note} onChange={(e) => setNote(e.target.value)} />
      {!leavesPlay && (
        <>
          <div style={styles.dialogLabel}>{answered ? "מתי מדברים שוב" : "מתי מנסים שוב"}</div>
          <DatePicks picks={CALL_PICKS} value={next} onPick={setNext} allowNone={answered} />
        </>
      )}
      <label style={styles.dialogLabel} htmlFor="call-stage">שלב</label>
      <select id="call-stage" style={{ ...styles.input, fontWeight: 600 }} value={stage} onChange={(e) => setStage(e.target.value)}>
        {STAGES.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
      </select>
      {stage === "interested" && lead.stage !== "interested" && <div style={styles.dialogNote}>אחרי השמירה ייפתח חלון התחלת הליווי. שום מייל לא יוצא לפני שתאשר.</div>}
      {stage === "lost" && <><div style={styles.dialogLabel}>למה לא ממשיך</div><ReasonPicker value={reason} onPick={setReason} /></>}
      <div style={styles.dialogBtns}>
        <MainBtn disabled={!!missing} onClick={() => onSave({ answered, note, next: leavesPlay || next === NO_CALL ? "" : next, stage, reason })}>{missing || "שמור"}</MainBtn>
      </div>
      {leaving
        ? <div style={styles.leaveRow}><span>מה שכתבת עוד לא נשמר.</span><button type="button" style={styles.linkDanger} onClick={onCancel}>לצאת בלי לשמור</button></div>
        : <div style={{ ...styles.dialogNote, textAlign: "center" }}>{answered ? "ההערה, הקשר האחרון, השיחה הבאה והשלב נשמרים יחד" : "נרשם שלא היה מענה, והשיחה עוברת למועד החדש"}</div>}
    </Dialog>
  );
}

// The question any window with typing in it asks before it closes.
function LeavePrompt({ what, onStay, onLeave }) {
  return (
    <Dialog title="לצאת בלי לשמור?" onClose={onStay}>
      <p style={styles.dialogText}>{what}</p>
      <div style={styles.dialogBtns}>
        <MainBtn onClick={onStay}>להמשיך לערוך</MainBtn>
        <SideBtn style={{ color: "#B42318", borderColor: "#F3C6C1" }} onClick={onLeave}>לצאת בלי לשמור</SideBtn>
      </div>
    </Dialog>
  );
}

// ============ States ============
// Deleting asks for the word "מחק" to be typed out rather than relying on a
// single click. The lead moves to the recycle bin with everything it holds.
function DeleteConfirm({ lead, onCancel, onConfirm }) {
  const [typed, setTyped] = useState("");
  const [reason, setReason] = useState("");
  const armed = typed.trim() === "מחק";
  return (
    <Dialog title={`מחיקת ${lead.name}`} sub="הליד יעבור לסל המחזור עם כל הפרטים, ואפשר לשחזר אותו משם" onClose={onCancel}>
      <label style={styles.dialogLabel} htmlFor="del-why">סיבת המחיקה, לא חובה</label>
      <input id="del-why" style={styles.input} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="למשל: כפילות, נוצר בטעות" />
      <label style={styles.dialogLabel} htmlFor="del-word">לאישור, הקלד מחק</label>
      <input id="del-word" style={styles.input} value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="מחק" autoComplete="off" />
      <div style={styles.dialogBtns}>
        <MainBtn disabled={!armed} style={armed ? { background: "#B91C1C" } : {}} onClick={() => onConfirm(lead, reason.trim())}>העבר לסל המחזור</MainBtn>
        <SideBtn onClick={onCancel}>ביטול</SideBtn>
      </div>
    </Dialog>
  );
}

// Recycle bin: everything sitting in the "Deleted" tab that has not been
// restored yet. Loaded on open rather than kept in app state, since it is a
// rarely-used recovery screen and should always show the sheet's current truth.
function DeletedBin({ onClose, onRestore }) {
  const [rows, setRows] = useState([]);
  const [state, setState] = useState("loading"); // loading | ready | error
  const [busyId, setBusyId] = useState(null);
  const { rows: userRows } = useUsers();
  const load = useCallback(async () => {
    setState("loading");
    try {
      const data = await callServer(API.deleted);
      setRows((data.deleted || []).map((r) => ({ ...r, id: String(r.id) })));
      setState("ready");
    } catch {
      setState("error");
    }
  }, []);
  useEffect(() => { load(); }, [load]);
  const restore = async (row) => {
    setBusyId(row.id);
    const ok = await onRestore(row);
    setBusyId(null);
    if (ok) setRows((rs) => rs.filter((r) => r.id !== row.id));
  };
  return (
    <Dialog title="סל המחזור" sub="לידים שנמחקו. שחזור מחזיר אותם עם כל הפרטים" onClose={onClose} width={560}>
      {state === "loading" && <div style={styles.centerState}><RefreshCw size={26} color={KAPPA.teal} className="spin" /></div>}
      {state === "error" && (
        <div style={styles.centerState}>
          <AlertCircle size={32} color="#B91C1C" />
          <p style={styles.stateText}>לא הצלחנו לטעון את סל המחזור.</p>
          <button style={styles.retryBtn} onClick={load}>נסה שוב</button>
        </div>
      )}
      {state === "ready" && rows.length === 0 && (
        <div style={styles.centerState}><Archive size={32} color="#94A3B8" /><p style={styles.stateText}>הסל ריק.</p></div>
      )}
      {state === "ready" && rows.map((r) => (
        <div key={`${r.id}-${r.deleted_at}`} style={styles.binRow}>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div style={styles.binName}>{r.name || "ללא שם"}</div>
            <div style={styles.binMeta}>נמחק {String(r.deleted_at || "").split(" ")[0] || "—"}{r.deleted_by ? ` · ${ownerLabel(r.deleted_by, userRows)}` : ""}</div>
            {r.delete_reason && <div style={styles.binReason}>סיבה: {r.delete_reason}</div>}
          </div>
          <button style={{ ...styles.restoreBtn, opacity: busyId === r.id ? 0.5 : 1 }} disabled={busyId === r.id} onClick={() => restore(r)}>
            <RotateCcw size={15} /> {busyId === r.id ? "משחזר…" : "שחזר"}
          </button>
        </div>
      ))}
    </Dialog>
  );
}

function Loading() {
  return (
    <div style={styles.centerState}>
      <RefreshCw size={30} color={KAPPA.teal} className="spin" />
      <p style={styles.stateText}>טוען…</p>
    </div>
  );
}
function ErrorState({ onRetry }) {
  return (
    <div style={styles.centerState}>
      <AlertCircle size={38} color="#B91C1C" />
      <p style={styles.stateText}>לא הצלחנו לטעון את הלידים.</p>
      <button style={styles.retryBtn} onClick={onRetry}>נסה שוב</button>
    </div>
  );
}
// Signed in with Google, but the server didn't confirm that this person may
// use the CRM. Nothing of the data is on screen.
function NoAccess({ kind, email, onRetry, onSignOut }) {
  const denied = kind === "denied";
  return (
    <div dir="rtl" style={styles.loginWrap}>
      <style>{css}</style>
      <div style={styles.loginCard}>
        <div style={styles.loginLogoWrap}><img src="/Logo.jpg" alt="Kappa Real Estate Investments" style={styles.loginLogoImg} /></div>
        <h2 style={styles.loginTitle}>{denied ? "אין לחשבון הזה גישה" : "לא הצלחנו לבדוק את ההרשאה"}</h2>
        <p style={styles.loginSub}>
          {denied
            ? <><bdi dir="ltr">{email}</bdi> לא ברשימת המשתמשים הפעילים. מנהל המערכת יכול להוסיף או להפעיל אותו במסך המשתמשים.</>
            : "השרת לא ענה. בלי האישור שלו לא נטענים נתונים. בדרך כלל זה מסתדר בניסיון נוסף."}
        </p>
        <div style={{ ...styles.dialogBtns, width: "100%" }}>
          {!denied && <MainBtn onClick={onRetry}>נסה שוב</MainBtn>}
          <SideBtn onClick={onSignOut}>{denied ? "כניסה עם חשבון אחר" : "התנתקות"}</SideBtn>
        </div>
      </div>
    </div>
  );
}

// ============ Campaign management ============
// Campaigns and their spend live side by side here: the list controls which
// campaigns the lead forms offer, and the ledger below records what each one
// cost. Both feed the Campaigns tab of the statistics screen.
// Drill-down for a single campaign: what it cost, when, and how that spend
// compares to the leads it brought in. The cost ledger here is editable, since
// charges are often entered retroactively and need correcting.
function CampaignDetail({ campaign, leads, costs, costState, onBack, onSaveCost, onDeleteCost, onRename, onToggle, busy, reloadCosts }) {
  const { fx } = useStats();
  const [range, setRange] = useState("all");
  const [customFrom, setCustomFrom] = useState("");
  const [customTo, setCustomTo] = useState("");
  const [form, setForm] = useState({ cost_id: "", campaign: campaign.name, spend_date: "", amount: "", currency: "ILS", note: "", created_at: "" });
  const [saving, setSaving] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [nameDraft, setNameDraft] = useState(campaign.name);
  // Deleting a charge is irreversible, so the button asks once before acting
  // rather than opening a modal for what is otherwise a one-click correction.
  const [confirmId, setConfirmId] = useState("");
  const [deletingId, setDeletingId] = useState("");

  const removeCost = async (c) => {
    const id = String(c.cost_id);
    if (confirmId !== id) { setConfirmId(id); return; }
    setDeletingId(id);
    const ok = await onDeleteCost(id);
    setDeletingId("");
    setConfirmId("");
    // If the row being edited was the one deleted, clear the form too.
    if (ok && form.cost_id === id) resetForm();
  };

  const bounds = rangeBounds(range, customFrom, customTo);
  const mine = costs.filter((c) => sameName(c.campaign, campaign.name));
  const inPeriod = mine.filter((c) => inPeriodOrAll(c.spend_date, bounds));
  const periodLeads = leads.filter((l) => sameName(l.campaign, campaign.name) && inPeriodOrAll(l.created_at, bounds));

  const totals = sumByCurrency(inPeriod);
  const totalText = hasCost(totals) ? fxMoney(totalIn(totals, fx), fx) : "—";
  const perLead = (hasCost(totals) && periodLeads.length)
    ? fxMoney(totalIn(totals, fx) / periodLeads.length, fx)
    : "—";
  const split = fxBreakdown(totals);
  const closed = periodLeads.filter((l) => l.stage === "closed").length;

  const sorted = inPeriod.slice().sort((a, b) => {
    const da = parseDMY(a.spend_date), db = parseDMY(b.spend_date);
    return (db ? db.getTime() : 0) - (da ? da.getTime() : 0);
  });

  const editing = form.cost_id !== "";
  const startEdit = (c) => {
    setForm({
      cost_id: String(c.cost_id || ""), campaign: campaign.name,
      spend_date: String(c.spend_date || ""), amount: String(c.amount || ""),
      currency: String(c.currency || "ILS").toUpperCase() === "USD" ? "USD" : "ILS",
      note: String(c.note || ""), created_at: String(c.created_at || ""),
    });
  };
  const resetForm = () => setForm({ cost_id: "", campaign: campaign.name, spend_date: "", amount: "", currency: "ILS", note: "", created_at: "" });

  const submit = async () => {
    setSaving(true);
    const ok = await onSaveCost(form);
    setSaving(false);
    if (ok) resetForm();
  };

  const commitRename = async () => {
    const name = nameDraft.trim();
    setRenaming(false);
    if (!name || name === campaign.name) return;
    await onRename(campaign, name);
  };

  return (
    <div>
      <button className="row-btn" style={styles.backBtn} onClick={onBack}>
        <ChevronLeft size={18} style={{ transform: "scaleX(-1)" }} /> חזרה לכל הקמפיינים
      </button>

      <div style={styles.detailHead}>
        {renaming ? (
          <input style={{ ...styles.input, maxWidth: 320, fontSize: 20 }} value={nameDraft} autoFocus
            onChange={(e) => setNameDraft(e.target.value)}
            onBlur={commitRename}
            onKeyDown={(e) => { if (e.key === "Enter") commitRename(); if (e.key === "Escape") { setRenaming(false); setNameDraft(campaign.name); } }} />
        ) : (
          <h1 style={styles.pageTitle}>{campaign.name}</h1>
        )}
        <div style={styles.detailActions}>
          {sameName(campaign.name, REFERRAL_CAMPAIGN)
            ? <span style={styles.lockedNote}><Lock size={14} /> השם קבוע. טופס ההפניה נשען עליו</span>
            : (
              <button style={styles.campToggleBtn} onClick={() => { setNameDraft(campaign.name); setRenaming(true); }}>
                <Pencil size={14} /> שנה שם
              </button>
            )}
          <button
            style={{ ...styles.campToggleBtn, opacity: busy === campaign.campaign_id ? 0.5 : 1,
              background: campaign.active ? "#F1F5F9" : KAPPA.tealSoft,
              color: campaign.active ? KAPPA.sub : KAPPA.tealDark,
              borderColor: campaign.active ? "#E2E8F0" : `${KAPPA.teal}55` }}
            disabled={busy === campaign.campaign_id}
            onClick={() => onToggle(campaign)}>
            <Power size={14} /> {campaign.active ? "השבת" : "הפעל"}
          </button>
        </div>
      </div>
      <p style={styles.pageSub}>
        <span style={{ ...styles.statusPill, background: campaign.active ? "#ECFDF5" : "#FEF2F2", color: campaign.active ? "#047857" : "#B91C1C" }}>
          <span style={{ ...styles.statusDot, background: campaign.active ? "#10B981" : "#EF4444" }} />
          {campaign.active ? "פעיל" : "לא פעיל"}
        </span>
      </p>

      <RangePicker value={range} onChange={setRange} customFrom={customFrom} customTo={customTo}
        onCustom={(f, t) => { setCustomFrom(f); setCustomTo(t); }} />

      <div style={styles.kpiRow} className="kpi-row">
        <Kpi icon={<Wallet size={20} />} tint="#F59E0B" label="סה״כ הושקע" value={<span style={styles.kpiValueText} title={split}>{totalText}</span>} />
        <Kpi icon={<Users size={20} />} tint={KAPPA.teal} label="לידים בתקופה" value={periodLeads.length} />
        <Kpi icon={<TrendingUp size={20} />} tint="#8B5CF6" label="עלות לליד" value={<span style={styles.kpiValueText}>{perLead}</span>} />
        <Kpi icon={<CheckCircle2 size={20} />} tint="#10B981" label="סגרו בתקופה" value={closed} />
      </div>

      <div style={styles.card}>
        <div style={styles.cardHead}>
          <h3 style={styles.cardTitle}>{editing ? "עריכת חיוב" : "הוספת עלות לקמפיין"}</h3>
          <span style={styles.cardHint}>{editing ? "עריכת חיוב קיים" : "תאריך, סכום ומטבע — החיוב יישמר תחת הקמפיין הזה"}</span>
        </div>
        <div style={styles.costForm} className="cost-form-lg">
          <div style={styles.costGrid}>
            <DateField label="תאריך החיוב" value={form.spend_date} onChange={(v) => setForm({ ...form, spend_date: v })} />
            <Field label="סכום">
              <input style={styles.input} value={form.amount} onChange={(e) => setForm({ ...form, amount: e.target.value })} dir="ltr" />
            </Field>
            <Field label="מטבע">
              <select style={styles.input} value={form.currency} onChange={(e) => setForm({ ...form, currency: e.target.value })}>
                <option value="ILS">₪ שקל</option>
                <option value="USD">$ דולר</option>
              </select>
            </Field>
          </div>
          <div style={styles.costNoteCell}>
            <Field label="הערה">
              <input style={styles.input} value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="למשל: חיוב חודש אוגוסט" />
            </Field>
          </div>
          <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
            <button style={{ ...styles.costSaveBtn, opacity: saving ? 0.5 : 1 }} disabled={saving} onClick={submit}>
              {saving ? "שומר…" : (editing ? "שמור שינויים" : "הוסף חיוב")}
            </button>
            {editing && (
              <button style={{ ...styles.campToggleBtn, marginTop: 14 }} onClick={resetForm}>ביטול עריכה</button>
            )}
          </div>
        </div>
      </div>

      <div style={{ ...styles.card, marginTop: 24 }}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>היסטוריית חיובים</h3></div>
        {costState === "loading" && (
          <div style={styles.centerState}><RefreshCw size={24} color={KAPPA.teal} className="spin" /><p style={styles.stateText}>טוען…</p></div>
        )}
        {costState === "error" && (
          <div style={styles.centerState}>
            <AlertCircle size={30} color="#EF4444" />
            <p style={styles.stateText}>לא הצלחנו לטעון את החיובים.</p>
            <button style={styles.retryBtn} onClick={reloadCosts}>נסה שוב</button>
          </div>
        )}
        {costState === "ready" && sorted.length === 0 && (
          <div style={{ padding: "16px 26px", color: KAPPA.sub, fontSize: 15 }}>
            {mine.length === 0 ? "עדיין לא תועדו חיובים לקמפיין הזה." : "אין חיובים בטווח התאריכים שנבחר."}
          </div>
        )}
        {costState === "ready" && sorted.length > 0 && (
          <div style={{ overflowX: "auto" }}>
            <table style={styles.statTable}>
              <thead>
                <tr>
                  <th style={styles.th}>תאריך</th>
                  <th style={styles.thCenter}>סכום</th>
                  <th style={styles.th}>הערה</th>
                  <th style={styles.thCenter}>פעולות</th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((c) => (
                  <tr key={c.cost_id} style={form.cost_id === String(c.cost_id) ? { background: KAPPA.tealSoft } : undefined}>
                    <td style={styles.tdName}>{c.spend_date}</td>
                    <td style={styles.tdCenter}>{money(c.amount, c.currency)}</td>
                    <td style={styles.td}>{c.note || "—"}</td>
                    <td style={styles.tdCenter}>
                      <div style={styles.rowActions}>
                        <button style={styles.campToggleBtn} onClick={() => startEdit(c)}>
                          <Pencil size={14} /> ערוך
                        </button>
                        <button
                          style={{
                            ...styles.campToggleBtn,
                            opacity: deletingId === String(c.cost_id) ? 0.5 : 1,
                            background: confirmId === String(c.cost_id) ? "#B91C1C" : "#FEF2F2",
                            color: confirmId === String(c.cost_id) ? "#fff" : "#B91C1C",
                            borderColor: confirmId === String(c.cost_id) ? "#B91C1C" : "#FECACA",
                          }}
                          disabled={deletingId === String(c.cost_id)}
                          onClick={() => removeCost(c)}
                          onBlur={() => setConfirmId((v) => (v === String(c.cost_id) ? "" : v))}>
                          <Trash2 size={14} />
                          {deletingId === String(c.cost_id)
                            ? "מוחק…"
                            : (confirmId === String(c.cost_id) ? "בטוח? לחץ שוב" : "מחק")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p style={styles.cardFoot}>
          עריכת חיוב מעדכנת את אותה שורה בגיליון ולא יוצרת שורה חדשה. מחיקה מסירה את השורה
          לצמיתות, ולכן הכפתור מבקש אישור בלחיצה שנייה.
        </p>
      </div>
    </div>
  );
}

function CampaignsAdmin({ leads, session, flash, onRenameLeads, onMoveLeads }) {
  const { rows, reload, save, state } = useCampaigns();
  const [newName, setNewName] = useState("");
  const [busy, setBusy] = useState("");

  const { costs, state: costState, ensure: ensureStats, reload: loadCosts, fx, setFx } = useStats();
  useEffect(() => { ensureStats(); }, [ensureStats]);
  const [openId, setOpenId] = useState(null); // campaign being drilled into

  const [moving, setMoving] = useState(null); // name typed by hand, whose leads are being moved
  const isMobile = useIsMobile();
  const groups = useMemo(() => campaignGroups(rows, leads, costs), [rows, leads, costs]);
  const noCampaign = leads.filter((l) => campaignKey(l) === NO_CAMPAIGN).length;

  const addCampaign = async () => {
    const name = newName.trim();
    if (!name) return;
    if (rows.some((r) => sameName(r.name, name))) { flash("קמפיין בשם הזה כבר קיים", "err"); return; }
    setBusy("add");
    const ok = await save({ name, active: true });
    setBusy("");
    if (ok) { setNewName(""); flash("הקמפיין נוסף"); }
    else flash("הוספת הקמפיין נכשלה", "err");
  };

  // A name typed by hand on a lead joins the managed list as it is.
  const adoptCampaign = async (g) => {
    setBusy(g.key);
    const ok = await save({ name: g.name, active: true });
    setBusy("");
    flash(ok ? `"${g.name}" נוסף לרשימה` : "ההוספה לרשימה נכשלה", ok ? "ok" : "err");
  };
  // Or its leads, and any charge written under it, move to a campaign that is
  // already there. Returns whether everything moved.
  const moveToCampaign = async (g, target) => {
    setBusy(g.key);
    const res = await onMoveLeads(g.name, target);
    let costsLeft = 0;
    for (const c of g.costs) {
      const ok = await saveCostEntry({ cost_id: c.cost_id, campaign: target, spend_date: c.spend_date, amount: c.amount, currency: c.currency, note: c.note, created_at: c.created_at, silent: true });
      if (!ok) costsLeft += 1;
    }
    setBusy("");
    const all = !res.failed && !costsLeft;
    flash(!all ? "חלק מהפרטים לא עברו. כדאי לנסות שוב"
      : res.moved ? `${countOf(res.moved, "ליד אחד עבר", "לידים עברו")} ל"${target}"` : `החיובים עברו ל"${target}"`, all ? "ok" : "err");
    return all;
  };

  const toggleActive = async (row) => {
    setBusy(row.campaign_id);
    const ok = await save({ campaign_id: row.campaign_id, name: row.name, active: !row.active, created_at: row.created_at });
    setBusy("");
    flash(ok ? (row.active ? "הקמפיין הושבת" : "הקמפיין הופעל") : "העדכון נכשל", ok ? "ok" : "err");
  };

  // ---- header figures ----
  const now = new Date();
  const leadsThisMonth = leads.filter((l) => {
    const d = parseDMY(l.created_at);
    return d && d.getMonth() === now.getMonth() && d.getFullYear() === now.getFullYear();
  }).length;
  const activeCount = rows.filter((r) => r.active).length;
  const topCampaign = groups.length && groups[0].leads.length ? groups[0].name : "—";
  // Averaged over every lead that carries a campaign, since a lead with no
  // campaign was never paid for through one. Currencies stay separate.
  const attributedLeads = leads.length - noCampaign;
  const costTotals = sumByCurrency(costs);
  const avgCostPerLead = (!hasCost(costTotals) || !attributedLeads)
    ? "—"
    : fxMoney(totalIn(costTotals, fx) / attributedLeads, fx);

  // Used by the drill-down view. Sending a cost_id updates that ledger row;
  // omitting it creates a new charge.
  const saveCostEntry = async (payload) => {
    try {
      await askServer(API.costAdd, { ...payload, created_by: session.email || "" });
      if (!payload.silent) flash(payload.cost_id ? "החיוב עודכן" : "החיוב נשמר");
      await loadCosts();
      return true;
    } catch {
      flash("החיוב לא נשמר. כדאי לבדוק תאריך וסכום", "err");
      return false;
    }
  };

  const deleteCostEntry = async (costId) => {
    try {
      await askServer(API.costDelete, { cost_id: costId });
      flash("החיוב נמחק");
      await loadCosts();
      return true;
    } catch {
      flash("מחיקת החיוב נכשלה", "err");
      return false;
    }
  };

  const renameCampaign = async (row, name) => {
    if (rows.some((r) => r.campaign_id !== row.campaign_id && sameName(r.name, name))) { flash("קמפיין בשם הזה כבר קיים", "err"); return; }
    setBusy(row.campaign_id);
    const ok = await save({ campaign_id: row.campaign_id, name, active: row.active, created_at: row.created_at });
    if (!ok) { setBusy(""); flash("העדכון נכשל", "err"); return; }
    // The campaign row is renamed; now move the leads and the cost ledger over
    // so nothing keeps pointing at a name that no longer exists.
    const res = onRenameLeads ? await onRenameLeads(row.name, name) : { moved: 0, failed: 0 };
    const mine = costs.filter((c) => sameName(c.campaign, row.name));
    for (const c of mine) {
      await saveCostEntry({ cost_id: c.cost_id, campaign: name, spend_date: c.spend_date, amount: c.amount, currency: c.currency, note: c.note, created_at: c.created_at, silent: true });
    }
    setBusy("");
    flash(res.failed
      ? `השם עודכן, אבל ${countOf(res.failed, "ליד אחד לא התעדכן", "לידים לא התעדכנו")}. נסה שוב`
      : `השם עודכן${res.moved ? `, גם אצל ${countOf(res.moved, "ליד אחד", "לידים")}` : ""}`,
      res.failed ? "err" : "ok");
  };

  const openCampaign = rows.find((r) => r.campaign_id === openId) || null;
  if (openCampaign) {
    return (
      <CampaignDetail
        campaign={openCampaign}
        leads={leads}
        costs={costs}
        costState={costState}
        reloadCosts={loadCosts}
        busy={busy}
        onBack={() => setOpenId(null)}
        onSaveCost={saveCostEntry}
        onDeleteCost={deleteCostEntry}
        onRename={renameCampaign}
        onToggle={toggleActive}
      />
    );
  }

  const costText = (g) => { const t = sumByCurrency(g.costs); return hasCost(t) ? fxMoney(totalIn(t, fx), fx) : ""; };
  const nameOf = (g) => (g.row ? (
    <button className="row-btn" style={styles.campName}
      title="פתח את הקמפיין — עלויות, ביצועים והיסטוריית חיובים"
      onClick={() => setOpenId(g.row.campaign_id)}>
      {g.name}
    </button>
  ) : g.name);
  const statusOf = (g) => {
    if (!g.row) return <UnlistedTag />;
    const on = g.row.active;
    return (
      <span style={{ ...styles.statusPill, background: on ? "#ECFDF5" : "#FEF2F2", color: on ? "#047857" : "#B91C1C" }}>
        <span style={{ ...styles.statusDot, background: on ? "#10B981" : "#EF4444" }} />
        {on ? "פעיל" : "לא פעיל"}
      </span>
    );
  };
  const actionsOf = (g) => {
    const r = g.row;
    if (!r) {
      const off = { opacity: busy === g.key ? 0.5 : 1 };
      return (
        <>
          <button style={{ ...styles.campCostBtn, ...off }} disabled={busy === g.key} onClick={() => adoptCampaign(g)}>
            <Plus size={14} /> הוסף לרשימה
          </button>
          <button style={{ ...styles.campToggleBtn, ...off, background: "#F1F5F9", color: KAPPA.sub }} disabled={busy === g.key || !rows.length} onClick={() => setMoving(g.key)}>
            <ArrowLeft size={14} /> העבר לקמפיין קיים
          </button>
        </>
      );
    }
    return (
      <>
        <button style={styles.campCostBtn}
          onClick={() => setOpenId(r.campaign_id)}
          title="הוסף או ערוך עלות לקמפיין הזה">
          <Wallet size={14} /> הוסף עלות
        </button>
        <button
          style={{ ...styles.campToggleBtn, opacity: busy === r.campaign_id ? 0.5 : 1,
            background: r.active ? "#F1F5F9" : KAPPA.tealSoft,
            color: r.active ? KAPPA.sub : KAPPA.tealDark,
            borderColor: r.active ? "#E2E8F0" : `${KAPPA.teal}55` }}
          disabled={busy === r.campaign_id}
          onClick={() => toggleActive(r)}>
          <Power size={14} /> {busy === r.campaign_id ? "…" : (r.active ? "השבת" : "הפעל")}
        </button>
      </>
    );
  };
  const movingGroup = groups.find((g) => g.key === moving && !g.row) || null;

  return (
    <div>
      {movingGroup && (
        <MoveCampaignDialog group={movingGroup} rows={rows} busy={busy === movingGroup.key} onClose={() => setMoving(null)}
          onMove={async (target) => { if (await moveToCampaign(movingGroup, target)) setMoving(null); }} />
      )}
      <h1 style={styles.pageTitle}>ניהול קמפיינים</h1>
      <p style={styles.pageSub}>הקמפיינים הפעילים כאן הם אלה שיוצעו בטופס ליד חדש</p>

      <div style={styles.kpiRow} className="kpi-row">
        <Kpi icon={<Users size={20} />} tint={KAPPA.teal} label="לידים החודש" value={leadsThisMonth} />
        <Kpi icon={<Megaphone size={20} />} tint="#6D28D9" label="קמפיינים בטופס ליד חדש" value={activeCount} />
        <Kpi icon={<TrendingUp size={20} />} tint="#10B981" label="הקמפיין המוביל"
          value={<span style={styles.kpiValueText}>{topCampaign}</span>} />
        {hasCost(costTotals) && <Kpi icon={<Wallet size={20} />} tint="#B45309" label="עלות ממוצעת לליד" value={avgCostPerLead} />}
      </div>
      <div style={{ ...styles.card, padding: "16px 22px", marginBottom: 20, display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
        <div style={{ flex: 1, minWidth: 220 }}>
          <div style={{ ...styles.cardTitle, marginBottom: 3 }}>טופס הפניה</div>
          <div style={{ ...styles.cardHint, margin: 0 }}>מי שממלא אותו נכנס לכאן כליד, עם שם המפנה. קישור אישי למשקיע נמצא בכרטיס שלו אחרי שסגר.</div>
        </div>
        <ReferralLink name="" flash={flash} />
      </div>

      <div style={styles.card}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>ניהול קמפיינים</h3></div>

        <div style={styles.addCampaignRow}>
          <input
            style={styles.addCampaignInput}
            placeholder="שם קמפיין חדש…"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") addCampaign(); }}
          />
          <button style={{ ...styles.addCampaignBtn, opacity: busy === "add" || !newName.trim() ? 0.5 : 1 }}
            disabled={busy === "add" || !newName.trim()} onClick={addCampaign}>
            {busy === "add" ? "מוסיף…" : "הוסף"}
          </button>
        </div>

        {state === "loading" && (
          <div style={styles.centerState}><RefreshCw size={24} color={KAPPA.teal} className="spin" /><p style={styles.stateText}>טוען קמפיינים…</p></div>
        )}
        {state === "error" && (
          <div style={styles.centerState}>
            <AlertCircle size={30} color="#EF4444" />
            <p style={styles.stateText}>לא הצלחנו לטעון את הקמפיינים.</p>
            <button style={styles.retryBtn} onClick={reload}>נסה שוב</button>
          </div>
        )}
        {state === "ready" && groups.length > 0 && isMobile && (
          <div>
            {groups.map((g) => (
              <div key={g.key} style={styles.campItem}>
                <div style={styles.campItemTop}>
                  <div style={{ ...styles.campItemName, minWidth: 0 }}>{nameOf(g)}</div>
                  {statusOf(g)}
                </div>
                <div style={styles.campMeta}>
                  {g.leads.length ? countOf(g.leads.length, "ליד אחד", "לידים") : "אין לידים"}{costText(g) && ` · עלות ${costText(g)}`}
                </div>
                <div style={styles.campItemActs}>{actionsOf(g)}</div>
              </div>
            ))}
          </div>
        )}
        {state === "ready" && groups.length > 0 && !isMobile && (
          <div style={{ overflowX: "auto" }}>
            <table style={styles.statTable}>
              <thead>
                <tr>
                  <th style={{ ...styles.th, ...styles.cellFirst }}>שם הקמפיין</th>
                  <th style={styles.thCenter}>סטטוס</th>
                  <th style={styles.thCenter}>כמות לידים</th>
                  {hasCost(costTotals) && <th style={styles.thCenter}>עלות מתועדת</th>}
                  <th style={styles.thCenter}>פעולות</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.key}>
                    <td style={{ ...styles.tdName, ...styles.cellFirst }}>{nameOf(g)}</td>
                    <td style={styles.tdCenter}>{statusOf(g)}</td>
                    <td style={styles.tdCenter}>{g.leads.length}</td>
                    {hasCost(costTotals) && <td style={styles.tdCenter} title={fxBreakdown(sumByCurrency(g.costs))}>{costText(g) || "—"}</td>}
                    <td style={styles.tdCenter}><div style={styles.campActions}>{actionsOf(g)}</div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {state === "ready" && groups.length === 0 && (
          <div style={{ padding: "16px 26px", color: KAPPA.sub, fontSize: 14 }}>עדיין אין קמפיינים. הוסף אחד למעלה.</div>
        )}
        <p style={styles.cardFoot}>
          {noCampaign > 0 && <>{countOf(noCampaign, "ליד אחד רשום", "לידים רשומים")} בלי קמפיין, ולכן לא {noCampaign === 1 ? "נספר" : "נספרים"} ברשימה.{" "}</>}
          {state === "ready" && groups.some((g) => !g.row) && <>"לא ברשימה" הוא שם שהוקלד ידנית בליד. אפשר להוסיף אותו לרשימה או להעביר את הלידים שלו לקמפיין קיים.{" "}</>}
          "הוסף עלות" פותח את כרטיס הקמפיין, עם טופס החיוב והיסטוריית החיובים. אחרי החיוב הראשון
          יופיעו כאן גם עלות לקמפיין ועלות לליד. השבתה מסתירה קמפיין מטופס ליד חדש, אבל משאירה
          אותו על לידים קיימים ובנתונים.
        </p>
      </div>

      {hasCost(costTotals) && <div style={{ ...styles.card, marginTop: 24 }}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>הגדרות מטבע</h3></div>
        <div style={styles.fxRow}>
          <Field label="שער המרה — 1 דולר בשקלים">
            <input style={{ ...styles.input, maxWidth: 160 }} dir="ltr" value={fx.usdIls}
              onChange={(e) => setFx({ usdIls: e.target.value })}
              onBlur={(e) => { const v = Number(e.target.value); setFx({ usdIls: v > 0 ? v : DEFAULT_FX.usdIls }); }} />
          </Field>
          <Field label="מטבע תצוגה">
            <select style={{ ...styles.input, maxWidth: 160 }} value={fx.display} onChange={(e) => setFx({ display: e.target.value })}>
              <option value="ILS">₪ שקל</option>
              <option value="USD">$ דולר</option>
            </select>
          </Field>
        </div>
        <p style={styles.cardFoot}>
          חיובים נשמרים במטבע שבו הוזנו. השער כאן משמש רק לתצוגה: כל הסכומים המצרפיים
          מוצגים במטבע אחד כדי שאפשר יהיה להשוות ביניהם, והפירוט המקורי מופיע בהצבעה עם העכבר.
        </p>
      </div>}
    </div>
  );
}

// A campaign name that is on leads but not on the managed list.
const UnlistedTag = () => (
  <span style={styles.unlistedTag} title="השם הוקלד ידנית בליד, ואינו ברשימת הקמפיינים">לא ברשימה</span>
);
function MoveCampaignDialog({ group, rows, busy, onClose, onMove }) {
  const [target, setTarget] = useState("");
  const names = group.leads.map((l) => l.name).filter(Boolean);
  const who = names.length > 4 ? `${names.slice(0, 4).join(", ")} ועוד ${names.length - 4}` : names.join(", ");
  return (
    <Dialog title="העברה לקמפיין קיים" sub={<>השם שהוקלד: <bdi>{group.name}</bdi></>} onClose={onClose} busy={busy}>
      {group.leads.length > 0 && (
        <p style={styles.dialogText}>
          {countOf(group.leads.length, "ליד אחד יעבור", "לידים יעברו")} לקמפיין שתבחר: <bdi>{who}</bdi>. השם הקודם יישמר כהערה בכרטיס.
        </p>
      )}
      <label style={{ ...styles.dialogLabel, marginTop: 0 }} htmlFor="move-campaign">לאיזה קמפיין?</label>
      <select id="move-campaign" style={styles.input} value={target} disabled={busy} onChange={(e) => setTarget(e.target.value)}>
        <option value="">בחר קמפיין</option>
        {rows.map((r) => <option key={r.campaign_id} value={r.name}>{r.name}{r.active ? "" : " (לא פעיל)"}</option>)}
      </select>
      <div style={styles.dialogBtns}>
        <MainBtn disabled={busy || !target} onClick={() => onMove(target)}>{busy ? "מעביר…" : "להעביר"}</MainBtn>
      </div>
    </Dialog>
  );
}

// Two tabs. "ההתראות שלי": each person switches their own notifications, inside
// whatever an admin allowed (blocked ones are hidden, mandatory ones are shown
// locked). "הרשאות צוות" (admins only): the per-person permission grid.
// Only explicit choices are sent to the server, so a switch nobody touched
// keeps following its default rather than being frozen at first-load state.
function NotificationsScreen({ session, flash }) {
  const { isAdmin, me, rows: userRows } = useUsers();
  const [prefs, setPrefs] = useState({});   // every person's own choices, by notifKey
  const [rules, setRules] = useState({});   // admin decisions, by notifKey
  const [state, setState] = useState("loading");
  const [rulesState, setRulesState] = useState("loading");
  const [busy, setBusy] = useState("");
  const [tab, setTab] = useState("mine");
  const email = ((session && session.email) || "").toLowerCase();
  const meUser = { email, role: isAdmin ? "admin" : ((me && me.role) || "sales") };

  const load = useCallback(async () => {
    setState("loading");
    setRulesState("loading");
    const [p, r] = await Promise.allSettled([callServer(API.notifPrefs), callServer(API.notifRules)]);
    if (p.status === "fulfilled") {
      const map = {};
      ((p.value && p.value.prefs) || []).forEach((row) => {
        if (row && row.email && row.notif_id) map[notifKey(row.email, row.notif_id)] = !!row.enabled;
      });
      setPrefs(map);
    }
    // A failed permissions load must not take the person's own screen down
    // with it: that screen falls back to the role defaults (which the server
    // enforces anyway), and only the admin tab reports the problem.
    if (r.status === "fulfilled") {
      const map = {};
      ((r.value && r.value.rules) || []).forEach((row) => {
        if (row && row.email && row.notif_id && NOTIF_MODES.some((m) => m.id === row.mode)) {
          map[notifKey(row.email, row.notif_id)] = row.mode;
        }
      });
      setRules(map);
      setRulesState("ready");
    } else {
      setRulesState("error");
    }
    setState(p.status === "fulfilled" ? "ready" : "error");
  }, []);
  useEffect(() => { load(); }, [load]);

  const toggle = async (n) => {
    const k = notifKey(email, n.id);
    const next = !ownNotifPref(prefs, email, n);
    setBusy(k);
    setPrefs((p) => ({ ...p, [k]: next }));
    try {
      await askServer(API.notifPrefSave, { email, notif_id: n.id, enabled: next });
    } catch {
      setPrefs((p) => ({ ...p, [k]: !next }));
      flash("שמירת ההעדפה נכשלה", "err");
    }
    setBusy("");
  };

  // Saved the moment it's clicked, like every other switch in the CRM; a
  // failed save puts the cell back and says so.
  const setRule = async (user, n, mode) => {
    if (notifModeFor(rules, user, n) === mode) return;
    const k = notifKey(user.email, n.id);
    const had = Object.prototype.hasOwnProperty.call(rules, k);
    const prev = rules[k];
    setBusy(k);
    setRules((r) => ({ ...r, [k]: mode }));
    try {
      await askServer(API.notifRuleSave, { email: user.email, notif_id: n.id, mode, updated_by: email });
    } catch {
      setRules((r) => {
        const c = { ...r };
        if (had) c[k] = prev; else delete c[k];
        return c;
      });
      flash("שמירת ההרשאה נכשלה", "err");
    }
    setBusy("");
  };

  const visible = NOTIFICATIONS.filter((n) => notifModeFor(rules, meUser, n) !== "off");
  const anyLocked = visible.some((n) => notifModeFor(rules, meUser, n) === "on");
  const team = userRows.filter((u) => u.active);

  return (
    <div>
      <h1 style={styles.pageTitle}>התראות</h1>
      {isAdmin && (
        <div style={styles.tabBar}>
          {[{ id: "mine", label: "ההתראות שלי" }, { id: "team", label: "הרשאות צוות" }].map((t) => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)} style={{ ...styles.tabBtn, ...(tab === t.id ? styles.tabBtnOn : {}) }}>{t.label}</button>
          ))}
        </div>
      )}
      <p style={styles.pageSub}>
        {tab === "team" && isAdmin
          ? "קבע לכל איש צוות אילו התראות הוא מקבל. כל שינוי נשמר מיד ונאכף גם בשרת."
          : "בחר אילו התראות מייל תרצה לקבל. ההגדרות אישיות ולא משפיעות על אחרים."}
      </p>

      {state === "loading" && (
        <div style={styles.centerState}><RefreshCw size={24} color={KAPPA.teal} className="spin" /><p style={styles.stateText}>טוען העדפות…</p></div>
      )}
      {state === "error" && (
        <div style={styles.centerState}>
          <AlertCircle size={30} color="#EF4444" />
          <p style={styles.stateText}>לא הצלחנו לטעון את ההעדפות.</p>
          <button style={styles.retryBtn} onClick={load}>נסה שוב</button>
        </div>
      )}

      {state === "ready" && tab === "team" && isAdmin && (
        <NotifPermissions users={team} rules={rules} prefs={prefs} state={rulesState}
          busy={busy} onSet={setRule} onRetry={load} />
      )}

      {state === "ready" && (tab === "mine" || !isAdmin) && (
        <>
          {visible.length === 0 && (
            <div style={{ ...styles.card, padding: "26px 28px", fontSize: 16, color: KAPPA.sub }}>
              מנהל המערכת לא הקצה לך התראות מייל כרגע.
            </div>
          )}
          {NOTIF_GROUPS.map((g) => {
            const items = visible.filter((n) => n.group === g);
            if (!items.length) return null;
            return (
              <div key={g} style={{ ...styles.card, marginBottom: 20 }}>
                <div style={styles.notifGroupHead}>
                  <Bell size={17} color={KAPPA.tealDark} />
                  <h3 style={styles.notifGroupTitle}>{g}</h3>
                  <span style={styles.notifGroupCount}>{items.length}</span>
                </div>
                {items.map((n, i) => {
                  const k = notifKey(email, n.id);
                  const locked = notifModeFor(rules, meUser, n) === "on";
                  const on = locked || ownNotifPref(prefs, email, n);
                  return (
                    <div key={n.id} style={{
                      ...styles.notifRow,
                      ...(i % 2 === 1 ? styles.notifRowAlt : {}),
                      ...(i === items.length - 1 ? styles.notifRowLast : {}),
                    }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={styles.notifLabel}>{n.label}</div>
                        {locked
                          ? <div style={styles.notifLockNote}><Lock size={13} /> חובה · נקבע על ידי מנהל</div>
                          : (n.admin && meUser.role === "admin" && <div style={styles.campMeta}>למנהלים בלבד</div>)}
                      </div>
                      <button
                        style={{ ...styles.campToggleBtn, opacity: busy === k ? 0.5 : 1,
                          background: on ? KAPPA.tealSoft : "#F1F5F9",
                          color: on ? KAPPA.tealDark : KAPPA.sub,
                          borderColor: on ? `${KAPPA.teal}55` : "#E2E8F0",
                          cursor: locked ? "not-allowed" : "pointer" }}
                        disabled={busy === k || locked}
                        title={locked ? "מנהל המערכת הגדיר את ההתראה הזו כחובה" : ""}
                        onClick={() => toggle(n)}>
                        {locked ? <Lock size={14} /> : <Power size={14} />} {on ? "מופעל" : "כבוי"}
                      </button>
                    </div>
                  );
                })}
              </div>
            );
          })}
          <p style={styles.costHint}>
            הסיכומים היומיים נשלחים בבוקר, והסעיפים השבועיים מצורפים אליהם בימי ראשון.
            סיכום שכל הסעיפים בו ריקים לא נשלח בכלל. התראות מסע המשקיעים אינן מוגדרות כאן
            וממשיכות לפעול כרגיל.
            {anyLocked && " התראות עם מנעול הוגדרו כחובה על ידי מנהל ולא ניתן לכבות אותן."}
          </p>
        </>
      )}
    </div>
  );
}

// The admin grid: one row per notification, one column per active team member,
// and a three-way switch in every cell. Under each switch is what actually
// happens today, so "לבחירתו" never hides whether the person gets the mail.
function NotifPermissions({ users, rules, prefs, state, busy, onSet, onRetry }) {
  if (state === "error") {
    return (
      <div style={styles.centerState}>
        <AlertCircle size={30} color="#EF4444" />
        <p style={styles.stateText}>לא הצלחנו לטעון את הרשאות ההתראות.</p>
        <button style={styles.retryBtn} onClick={onRetry}>נסה שוב</button>
      </div>
    );
  }
  if (state === "loading") {
    return <div style={styles.centerState}><RefreshCw size={24} color={KAPPA.teal} className="spin" /></div>;
  }
  if (!users.length) {
    return (
      <div style={{ ...styles.card, padding: "26px 28px", fontSize: 16, color: KAPPA.sub }}>
        אין עדיין משתמשים פעילים. הוסיפו את אנשי הצוות במסך המשתמשים, והם יופיעו כאן.
      </div>
    );
  }
  return (
    <>
      <div style={styles.card}>
        <div style={{ overflowX: "auto" }}>
          <table style={styles.statTable}>
            <thead>
              <tr>
                <th style={{ ...styles.th, ...styles.permThFirst }}>התראה</th>
                {users.map((u) => (
                  <th key={u.email} style={styles.permTh}>
                    <div style={styles.permUserName}>{u.name || u.email}</div>
                    <span style={styles.permUserRole}>{roleLabel(u.role)}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {NOTIF_GROUPS.map((g) => (
                <React.Fragment key={g}>
                  <tr>
                    <td colSpan={users.length + 1} style={styles.permGroupRow}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        <Bell size={16} /> {g}
                      </span>
                    </td>
                  </tr>
                  {NOTIFICATIONS.filter((n) => n.group === g).map((n, i) => {
                    const rowBg = i % 2 === 1 ? "#FBFCFD" : "#FFFFFF";
                    return (
                      <tr key={n.id} style={{ background: rowBg }}>
                        <td style={{ ...styles.permLabelCell, background: rowBg }}>
                          <div style={styles.notifLabel}>{n.label}</div>
                          {n.admin && <div style={styles.campMeta}>ברירת מחדל: למנהלים בלבד</div>}
                        </td>
                        {users.map((u) => {
                          const k = notifKey(u.email, n.id);
                          const mode = notifModeFor(rules, u, n);
                          const gets = receivesNotif(rules, prefs, u, n);
                          return (
                            <td key={u.email} style={styles.permCell}>
                              <div style={styles.permSeg} role="radiogroup" aria-label={`${n.label}: ${u.name || u.email}`}>
                                {NOTIF_MODES.map((m) => {
                                  const active = mode === m.id;
                                  return (
                                    <button key={m.id} role="radio" aria-checked={active}
                                      disabled={busy === k}
                                      onClick={() => onSet(u, n, m.id)}
                                      className="perm-seg-btn"
                                      style={{
                                        ...styles.permSegBtn,
                                        ...(active ? { background: m.on.bg, color: m.on.fg, boxShadow: `inset 0 0 0 1.5px ${m.on.ring}` } : {}),
                                        opacity: busy === k ? 0.55 : 1,
                                      }}>
                                      {m.label}
                                    </button>
                                  );
                                })}
                              </div>
                              <div style={{ ...styles.permStatus, color: gets ? "#047857" : KAPPA.sub }}>
                                <span style={{ ...styles.permDot, background: gets ? "#10B981" : "#CBD5E1" }} />
                                {gets ? "מקבל" : "לא מקבל"}
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <p style={styles.costHint}>
        <strong>חסום:</strong> ההתראה לא נשלחת ולא מופיעה אצל המשתמש.{" "}
        <strong>לבחירתו:</strong> המשתמש מפעיל ומכבה בעצמו במסך ההתראות שלו.{" "}
        <strong>חובה:</strong> נשלחת תמיד, ואצל המשתמש היא מוצגת נעולה.
        <br />
        משבצת שלא שיניתם פועלת לפי ברירת המחדל: התראות שמסומנות "למנהלים בלבד" חסומות למי שאינו מנהל,
        וכל השאר לבחירת המשתמש. משתמשים מושבתים לא מופיעים כאן כי הם לא מקבלים מיילים בכלל.
        מי שביצע פעולה בעצמו לא מקבל עליה התראה, גם כשההתראה מוגדרת כחובה.
      </p>
    </>
  );
}

function NavItem({ icon, label, active, onClick }) {
  return (
    <button onClick={onClick} className="nav-item" aria-current={active ? "page" : undefined} style={{
      ...styles.navItem,
      background: active ? "rgba(31,169,184,0.14)" : "transparent",
      color: active ? "#fff" : "rgba(255,255,255,0.78)",
    }}>
      <span style={{ opacity: active ? 1 : 0.7 }}>{icon}</span>{label}
      {active && <span style={styles.navActive} />}
    </button>
  );
}

function BottomNavItem({ icon, label, active, onClick }) {
  return (
    <button onClick={onClick} style={{
      ...styles.bottomNavItem,
      color: active ? KAPPA.action : KAPPA.sub,
    }} aria-current={active ? "page" : undefined}>
      {icon}
      <span style={{ fontSize: 13, fontWeight: active ? 700 : 500, whiteSpace: "nowrap" }}>{label}</span>
    </button>
  );
}

// ============ Analytics ============
// Stage-transition events and campaign costs both live in the Leads
// spreadsheet and are fetched together from /crm/stats.

const RANGES = [
  { id: "30", label: "30 יום" },
  { id: "90", label: "90 יום" },
  { id: "year", label: "השנה" },
  { id: "all", label: "הכל" },
];
// Resolve a preset into concrete bounds. `null` on either side means unbounded.
function rangeBounds(id, customFrom, customTo) {
  if (id === "custom") {
    return { from: parseDMY(customFrom) || null, to: parseDMY(customTo) || null };
  }
  if (id === "all") return { from: null, to: null };
  const now = new Date();
  if (id === "year") return { from: new Date(now.getFullYear(), 0, 1), to: null };
  const days = Number(id) || 30;
  const from = new Date();
  from.setHours(0, 0, 0, 0);
  from.setDate(from.getDate() - days);
  return { from, to: null };
}
const inRange = (d, b) => {
  if (!d) return false;
  if (b.from && d < b.from) return false;
  if (b.to) { const end = new Date(b.to); end.setHours(23, 59, 59, 999); if (d > end) return false; }
  return true;
};
// "הכול" really is everything: something with no readable date counts there too.
const inPeriodOrAll = (date, b) => (!b.from && !b.to) || inRange(parseDMY(date), b);
const money = (n, cur) => (cur === "USD" ? "$" : "₪") + Math.round(Number(n) || 0).toLocaleString("en-US");

// Cost totals are kept per currency rather than summed blindly — mixing
// shekels and dollars into one number would produce a confident wrong answer.
function sumByCurrency(rows) {
  const out = {};
  rows.forEach((r) => {
    const cur = String(r.currency || "ILS").toUpperCase() === "USD" ? "USD" : "ILS";
    out[cur] = (out[cur] || 0) + (Number(r.amount) || 0);
  });
  return out;
}
const currencyList = (totals) => Object.keys(totals).filter((c) => totals[c] > 0);
// Convert a per-currency map into one number in the chosen display currency.
function totalIn(totals, fx) {
  const rate = Number(fx && fx.usdIls) > 0 ? Number(fx.usdIls) : DEFAULT_FX.usdIls;
  const ils = (totals.ILS || 0) + (totals.USD || 0) * rate;
  return (fx && fx.display) === "USD" ? ils / rate : ils;
}
const fxMoney = (n, fx) => money(n, (fx && fx.display) || "ILS");
// The untouched per-currency split, shown as a tooltip next to converted sums.
const fxBreakdown = (totals) => currencyList(totals).map((c) => money(totals[c], c)).join(" + ");
const hasCost = (totals) => currencyList(totals).length > 0;

function RangePicker({ value, onChange, customFrom, customTo, onCustom }) {
  return (
    <div style={styles.rangeWrap}>
      <div style={styles.rangeBtns}>
        {RANGES.map((r) => (
          <button key={r.id} onClick={() => onChange(r.id)} style={{
            ...styles.rangeBtn,
            background: value === r.id ? KAPPA.action : "#fff",
            color: value === r.id ? "#fff" : KAPPA.graphite,
            borderColor: value === r.id ? KAPPA.teal : "#E2E8F0",
          }}>{r.label}</button>
        ))}
        <button onClick={() => onChange("custom")} style={{
          ...styles.rangeBtn,
          background: value === "custom" ? KAPPA.action : "#fff",
          color: value === "custom" ? "#fff" : KAPPA.graphite,
          borderColor: value === "custom" ? KAPPA.teal : "#E2E8F0",
        }}>טווח מותאם</button>
      </div>
      {value === "custom" && (
        // In RTL the first child renders rightmost, so "עד תאריך" is declared
        // first to place it on the right and "מתאריך" on the left, as asked.
        <div style={styles.rangeCustom}>
          <div style={styles.rangeDateField}>
            <DateField label="עד תאריך" value={customTo} onChange={(v) => onCustom(customFrom, v)} />
          </div>
          <div style={styles.rangeDateField}>
            <DateField label="מתאריך" value={customFrom} onChange={(v) => onCustom(v, customTo)} />
          </div>
        </div>
      )}
    </div>
  );
}

// Horizontal bar for the statistics screens. Deliberately chunkier than the
// overview-tab bars, which stay compact because they sit in a narrow card.
function Bar({ label, count, max, color, suffix }) {
  return (
    <div style={styles.barRowLg}>
      <span style={styles.barLabelLg} title={label}>{label}</span>
      <div style={styles.barTrackLg}>
        <div style={{ ...styles.barFillLg, width: `${max ? (count / max) * 100 : 0}%`, background: color }} />
      </div>
      <span style={styles.barCountLg}>{suffix != null ? suffix : count}</span>
    </div>
  );
}

// Ordered path a lead is expected to travel. "future" and "lost" sit outside
// it: not every lead passes through them, so they're reported beside the
// path rather than as steps of it.
const FUNNEL_PATH = ["new", "contact", "meeting", "interested", "closed"];

// Every stage each lead has ever been moved into, from the Events log.
const stagesByLead = (events) => new Map(Array.from(movesByLead(events), ([id, moves]) => [id, new Set(moves.map((m) => m.to))]));
// How far along FUNNEL_PATH a lead got: the furthest of its current stage and
// every stage in its history. Reaching a step counts as passing all the steps
// before it, so a lead that went straight from "בתיאום פגישה" to a yes still
// counts as having reached the meeting, and a lead lost after a meeting still
// counts for the meeting. That keeps every conversion rate at or below 100%.
// Creating a lead isn't logged as an event, so every lead starts at "new".
function reachIndex(lead, history) {
  const seen = history.get(String(lead.id)) || new Set();
  let best = 0;
  [lead.stage, ...seen].forEach((st) => {
    const i = FUNNEL_PATH.indexOf(String(st || ""));
    if (i > best) best = i;
  });
  return best;
}
const everIn = (lead, history, stage) =>
  lead.stage === stage || (history.get(String(lead.id)) || new Set()).has(stage);

// Cohort funnel: the leads created in the chosen period, each counted up to the
// furthest step it has reached so far (whenever that happened). Counting moves
// inside the period instead would mix cohorts — a lead created in October and
// closed in December would show up in December as a close with no lead behind it.
function FunnelTab({ events, bounds, leads }) {
  const history = useMemo(() => stagesByLead(events), [events]);
  const cohort = leads.filter((l) => inRange(parseDMY(l.created_at), bounds));

  if (cohort.length === 0) {
    return (
      <div style={styles.card}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>משפך והמרות</h3></div>
        <div style={{ padding: "0 26px 22px", color: KAPPA.sub, fontSize: 14 }}>אין לידים שנוצרו בטווח שנבחר.</div>
      </div>
    );
  }

  const interestedAt = FUNNEL_PATH.indexOf("interested");
  const meetingAt = FUNNEL_PATH.indexOf("meeting");
  const rows = cohort.map((l) => {
    const r = reachIndex(l, history);
    const fut = everIn(l, history, "future");
    // A meeting was set if the lead has a meeting date, or moved to a stage
    // that comes with one. It took place if the lead went on to "מתלבט" or
    // further, or said no after its date had passed. Leads still sitting in
    // "נקבעה פגישה" past their date don't count (no-show or not updated).
    const md = parseDMY(l.meeting_date);
    const met = r >= meetingAt || fut || !!md;
    const lostAfterMeeting = l.stage === "lost" && !!md && md < startOfToday();
    return { r, met, held: fut || r >= interestedAt || lostAfterMeeting };
  });
  const funnelSteps = [
    { ...stageOf("new"), id: "new", count: rows.length },
    { ...stageOf("contact"), id: "contact", count: rows.filter((x) => x.r >= 1 || x.met).length },
    { ...stageOf("meeting"), id: "meeting", count: rows.filter((x) => x.met).length },
    { id: "held", label: "פגישה התקיימה", color: "#6D28D9", count: rows.filter((x) => x.held).length },
    { ...stageOf("interested"), id: "interested", count: rows.filter((x) => x.r >= interestedAt).length },
    { ...stageOf("closed"), id: "closed", count: rows.filter((x) => x.r >= FUNNEL_PATH.indexOf("closed")).length },
  ];
  const counts = funnelSteps;
  const maxCount = Math.max(1, counts[0].count);
  const steps = [];
  for (let i = 1; i < counts.length; i++) {
    const prev = counts[i - 1].count;
    const cur = counts[i].count;
    steps.push({ from: counts[i - 1].label, to: counts[i].label, rate: prev > 0 ? Math.round((cur / prev) * 100) : null, cur, prev });
  }
  const futureLeads = cohort.filter((l) => everIn(l, history, "future"));
  const futureAdvanced = futureLeads.filter((l) => reachIndex(l, history) >= interestedAt).length;
  const lostLeads = cohort.filter((l) => l.stage === "lost");
  const stillOpen = cohort.filter((l) => FUNNEL_STAGES.includes(l.stage)).length;
  const closedCount = counts[counts.length - 1].count;
  const overall = Math.round((closedCount / cohort.length) * 100);
  const rateColor = (r) => (r == null ? KAPPA.sub : r >= 50 ? "#047857" : r >= 25 ? "#B45309" : "#B42318");

  // Lost reasons for the cohort, most common first; leads with no reason picked
  // are shown as such rather than dropped, so the total adds up.
  const reasonCounts = {};
  lostLeads.forEach((l) => {
    const r = String(l.lost_reason || "").trim() || "ללא סיבה";
    reasonCounts[r] = (reasonCounts[r] || 0) + 1;
  });
  const reasons = Object.entries(reasonCounts).sort((a, b) => b[1] - a[1]);
  const maxReason = Math.max(1, ...reasons.map((r) => r[1]));

  return (
    <div style={styles.statGrid} className="dash-grid">
      <div style={styles.card}>
        <div style={styles.cardHead}>
          <h3 style={styles.cardTitle}>עד איפה הגיעו הלידים</h3>
          <div style={styles.convMeta}>מתוך {countOf(cohort.length, "ליד אחד שנוצר", "לידים שנוצרו")} בתקופה. ליד נספר בכל שלב שהגיע אליו או עבר אותו.</div>
        </div>
        <div style={{ padding: "8px 4px" }}>
          {counts.map((c) => <Bar key={c.id} label={c.label} count={c.count} max={maxCount} color={c.color} />)}
          <div style={styles.statDivider} />
          <Bar label={`עברו ב"${stageOf("future").label}"`} count={futureLeads.length} max={maxCount} color={stageOf("future").color} />
          <Bar label={stageOf("lost").label} count={lostLeads.length} max={maxCount} color={stageOf("lost").color} />
          <Bar label="עדיין בתהליך" count={stillOpen} max={maxCount} color="#CBD5E1" />
        </div>
      </div>
      <div style={styles.card}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>שיעורי המרה בין שלבים</h3></div>
        <div style={{ padding: "6px 22px 10px" }}>
          {steps.map((st, i) => (
            <div key={i} style={styles.convRow}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={styles.convLabel}>{st.from} ← {st.to}</div>
                <div style={styles.convMeta}>{st.cur} מתוך {st.prev}</div>
              </div>
              <div style={{ ...styles.convRate, color: rateColor(st.rate) }}>{st.rate == null ? "—" : st.rate + "%"}</div>
            </div>
          ))}
          {futureLeads.length > 0 && (
            <div style={styles.convRow}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={styles.convLabel}>{stageOf("future").label} ← {stageOf("interested").label}</div>
                <div style={styles.convMeta}>{futureAdvanced} מתוך {futureLeads.length}</div>
              </div>
              <div style={{ ...styles.convRate, color: rateColor(Math.round((futureAdvanced / futureLeads.length) * 100)) }}>
                {Math.round((futureAdvanced / futureLeads.length) * 100)}%
              </div>
            </div>
          )}
          <div style={{ ...styles.convRow, borderBottom: "none" }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ ...styles.convLabel, fontWeight: 800 }}>מליד חדש לסגירה</div>
              <div style={styles.convMeta}>
                {closedCount} מתוך {cohort.length}
                {stillOpen > 0 && ` · ${countOf(stillOpen, "אחד עדיין", "עדיין")} בתהליך, והאחוזים עוד יכולים לעלות`}
              </div>
            </div>
            <div style={{ ...styles.convRate, color: rateColor(overall) }}>{overall}%</div>
          </div>
        </div>
      </div>
      {lostLeads.length > 0 && (
        <div style={styles.card}>
          <div style={styles.cardHead}>
            <h3 style={styles.cardTitle}>למה לידים לא המשיכו</h3>
            <div style={styles.convMeta}>{countOf(lostLeads.length, "ליד אחד", "לידים")} מהתקופה בשלב "{stageOf("lost").label}"</div>
          </div>
          <div style={{ padding: "8px 4px" }}>
            {reasons.map(([r, n]) => <Bar key={r} label={r} count={n} max={maxReason} color={r === "ללא סיבה" ? "#CBD5E1" : "#94A3B8"} />)}
          </div>
        </div>
      )}
    </div>
  );
}

function CampaignsTab({ leads, costs, bounds, events }) {
  const { fx } = useStats();
  const history = useMemo(() => stagesByLead(events || []), [events]);

  const { rows: listed, state: listState } = useCampaigns();

  const inPeriodLead = (l) => inPeriodOrAll(l.created_at, bounds);
  const inPeriodCost = (c) => inPeriodOrAll(c.spend_date, bounds);
  const periodLeads = leads.filter(inPeriodLead);
  const periodCosts = costs.filter(inPeriodCost);
  const noCampaign = periodLeads.filter((l) => campaignKey(l) === NO_CAMPAIGN).length;

  // The same campaigns as in the campaigns screen, with the period's numbers.
  const rows = campaignGroups(listed, leads, costs).map((g) => {
    const ls = g.leads.filter(inPeriodLead);
    const totals = sumByCurrency(g.costs.filter(inPeriodCost));
    const closed = ls.filter((l) => l.stage === "closed").length;
    // Said yes at some point, even if it later closed or dropped out.
    const interested = ls.filter((l) => reachIndex(l, history) >= FUNNEL_PATH.indexOf("interested")).length;
    const unreachable = ls.filter((l) => l.stage === "lost" && String(l.lost_reason || "").trim() === UNREACHABLE_REASON).length;
    return { key: g.key, name: g.name, unlisted: listState === "ready" && !g.row, leads: ls.length, closed, interested, unreachable, totals };
  }).sort((a, b) => b.leads - a.leads);

  const maxLeads = Math.max(1, ...rows.map((r) => r.leads));
  // Until a cost is recorded there is nothing to show in the cost columns.
  const anyCost = hasCost(sumByCurrency(costs));
  const grandTotals = sumByCurrency(periodCosts);

  // Cost per lead is only meaningful when there are both costs and leads;
  // showing "₪0" or a division by zero would read as a real figure.
  const perLead = (totals, n) => (!hasCost(totals) || !n) ? "—" : fxMoney(totalIn(totals, fx) / n, fx);
  const totalText = (totals) => hasCost(totals) ? fxMoney(totalIn(totals, fx), fx) : "—";

  return (
    <div>
      <div style={styles.kpiRow} className="kpi-row">
        <Kpi icon={<Users size={20} />} tint={KAPPA.teal} label="לידים בתקופה" value={periodLeads.length} />
        <Kpi icon={<Target size={20} />} tint="#6D28D9" label="קמפיינים שהביאו לידים" value={rows.filter((r) => r.leads > 0).length} />
        {anyCost && <Kpi icon={<Wallet size={20} />} tint="#B45309" label="עלות בתקופה" value={<span title={fxBreakdown(grandTotals)}>{totalText(grandTotals)}</span>} />}
        <Kpi icon={<CheckCircle2 size={20} />} tint="#10B981" label="סגרו בתקופה" value={periodLeads.filter((l) => l.stage === "closed").length} />
      </div>

      <div style={styles.card}>
        <div style={styles.cardHead}>
          <h3 style={styles.cardTitle}>ביצועים לפי קמפיין</h3>
          <span style={styles.cardHint}>{anyCost ? "עלויות נרשמות במסך הקמפיינים, בתוך כרטיס הקמפיין" : "עלות לליד ולסגירה יופיעו כאן אחרי שתירשם עלות במסך הקמפיינים"}</span>
        </div>

        {!periodLeads.length && !periodCosts.length ? (
          <div style={{ padding: "4px 26px 22px", color: KAPPA.sub, fontSize: 14 }}>אין לידים או עלויות בטווח שנבחר.</div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={styles.statTable}>
              <thead>
                <tr>
                  <th style={{ ...styles.th, ...styles.cellFirst }}>קמפיין</th>
                  <th style={styles.th}>לידים</th>
                  <th style={styles.th}>אמרו כן</th>
                  <th style={styles.th}>סגרו</th>
                  <th style={styles.th} title={UNREACHABLE_REASON}>לא עונים</th>
                  {anyCost && <><th style={styles.th}>עלות</th><th style={styles.th}>עלות לליד</th><th style={styles.th}>עלות לסגירה</th></>}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.key}>
                    <td style={{ ...styles.tdName, ...styles.cellFirst }}><span style={styles.nameWithTag}>{r.name}{r.unlisted && <UnlistedTag />}</span></td>
                    <td style={styles.td}>{r.leads}</td>
                    <td style={styles.td}>{r.interested}</td>
                    <td style={styles.td}>{r.closed}</td>
                    <td style={styles.td}>{r.unreachable || "—"}</td>
                    {anyCost && (
                      <>
                        <td style={styles.td} title={fxBreakdown(r.totals)}>{totalText(r.totals)}</td>
                        <td style={styles.td}>{perLead(r.totals, r.leads)}</td>
                        <td style={styles.td}>{perLead(r.totals, r.closed)}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {noCampaign > 0 && <p style={styles.cardFoot}>{countOf(noCampaign, "ליד אחד רשום", "לידים רשומים")} בלי קמפיין, ולכן לא {noCampaign === 1 ? "נספר" : "נספרים"} בטבלה.</p>}
      </div>

      {rows.some((r) => r.leads > 0) && (
        <div style={{ ...styles.card, marginTop: 24 }}>
          <div style={styles.cardHead}><h3 style={styles.cardTitle}>לידים לפי קמפיין</h3></div>
          <div style={{ padding: "0 4px 16px" }}>
            {rows.filter((r) => r.leads > 0).map((r, i) => (
              <Bar key={r.key} label={r.name} count={r.leads} max={maxLeads} color={CAMPAIGN_COLORS[i % CAMPAIGN_COLORS.length]} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
const CAMPAIGN_COLORS = ["#1FA9B8", "#8B5CF6", "#F59E0B", "#10B981", "#6366F1", "#EF4444", "#0EA5E9"];

const STATS_TABS = [
  { id: "funnel", label: "משפך והמרות" },
  { id: "campaigns", label: "קמפיינים" },
];
function StatsScreen({ leads }) {
  const [tab, setTab] = useState("funnel");
  const [range, setRange] = useState("all");
  const [customFrom, setCustomFrom] = useState("");
  const [customTo, setCustomTo] = useState("");
  const { events, costs, state, ensure, reload } = useStats();
  useEffect(() => { ensure(); }, [ensure]);
  const bounds = rangeBounds(range, customFrom, customTo);
  return (
    <div>
      <h1 style={styles.pageTitle}>נתונים</h1>
      <div style={styles.tabBar} role="tablist">
        {STATS_TABS.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)} style={{ ...styles.tabBtn, ...(tab === t.id ? styles.tabBtnOn : {}) }}>{t.label}</button>
        ))}
      </div>
      <RangePicker value={range} onChange={setRange} customFrom={customFrom} customTo={customTo}
        onCustom={(f, t) => { setCustomFrom(f); setCustomTo(t); }} />
      {(state === "loading" || state === "idle") && (
        <div style={styles.centerState}><RefreshCw size={26} color={KAPPA.teal} className="spin" /><p style={styles.stateText}>טוען נתונים…</p></div>
      )}
      {state === "error" && (
        <div style={styles.centerState}>
          <AlertCircle size={32} color="#B91C1C" />
          <p style={styles.stateText}>לא הצלחנו לטעון את הנתונים.</p>
          <button style={styles.retryBtn} onClick={reload}>נסה שוב</button>
        </div>
      )}
      {state === "ready" && tab === "funnel" && <FunnelTab events={events} bounds={bounds} leads={leads} />}
      {state === "ready" && tab === "campaigns" && <CampaignsTab leads={leads} costs={costs} bounds={bounds} events={events} />}
    </div>
  );
}

// ============ What has to be done ============
// One line per lead for its next call, whether it was entered as a date on the
// lead or as a task, plus every other open task. `who` narrows it to one person;
// what nobody is marked on belongs to whoever gets the automatic tasks. The
// morning email (Build Digests in n8n) follows the same rules.
const belongsTo = (who, owner) => !who || String(owner || DEFAULT_TASK_OWNER).trim().toLowerCase() === who;
function workItems(leads, who) {
  const theirs = (owner, lead) => belongsTo(who, owner || lead.owner);
  const out = [];
  leads.forEach((lead) => {
    const open = parseTasks(lead).filter((t) => !t.done);
    if (isInPlay(lead)) {
      const calls = open.filter((t) => t.type === CALL_TYPE);
      const date = parseDMY(lead.next_call);
      const task = calls.find((t) => t.due === lead.next_call) || earliestOpenCall(calls) || calls[0] || null;
      if ((date || task) && theirs(task && task.owner, lead)) {
        out.push({ key: `${lead.id}:call`, kind: "call", lead, task, due: date || parseDMY(task.due), owner: (task && task.owner) || lead.owner || "" });
      }
    }
    open.filter((t) => t.type !== CALL_TYPE && theirs(t.owner, lead))
      .forEach((t) => out.push({ key: `${lead.id}:${t.id}`, kind: "task", lead, task: t, due: parseDMY(t.due), owner: t.owner || lead.owner || "" }));
  });
  return out.sort((a, b) => (a.due ? a.due.getTime() : Infinity) - (b.due ? b.due.getTime() : Infinity) || String(a.lead.name).localeCompare(String(b.lead.name), "he"));
}
// "שלי" when the person has anything of their own, otherwise everyone's. A
// choice made by hand is remembered in this browser.
const SCOPE_KEY = "kappa_scope";
function useScope(leads, session) {
  const me = String((session && session.email) || "").toLowerCase();
  const [picked, setPicked] = useState(() => { try { return localStorage.getItem(SCOPE_KEY) || ""; } catch { return ""; } });
  const hasOwn = useMemo(() => workItems(leads, me).length > 0, [leads, me]);
  const scope = picked === "mine" || picked === "all" ? picked : (hasOwn ? "mine" : "all");
  const pick = (v) => { setPicked(v); try { localStorage.setItem(SCOPE_KEY, v); } catch { /* per-browser convenience only */ } };
  return { scope, pick, who: scope === "mine" ? me : "" };
}
const ScopeToggle = ({ scope, pick }) => (
  <div style={styles.viewToggle} role="radiogroup" aria-label="של מי">
    {[["mine", "שלי"], ["all", "של כולם"]].map(([id, label]) => (
      <button key={id} role="radio" aria-checked={scope === id} onClick={() => pick(id)} style={{ ...styles.toggleBtn, ...(scope === id ? styles.toggleActive : {}) }}>{label}</button>
    ))}
  </div>
);

// Dial and WhatsApp, for anyone with a number.
function ContactButtons({ phone, icons, stop }) {
  const tel = telLink(phone), wa = waLink(phone);
  if (!tel) return null;
  const hold = stop ? { onClick: (e) => e.stopPropagation(), onPointerDown: (e) => e.stopPropagation() } : {};
  const st = icons ? styles.iconAct : styles.workBtn;
  return (
    <>
      <a href={tel} style={st} {...hold} title={`חיוג ל-${fmtPhone(phone)}`} aria-label="חיוג"><Phone size={icons ? 15 : 17} />{!icons && " חייג"}</a>
      {wa && <a href={wa} target="_blank" rel="noopener noreferrer" style={st} {...hold} title="הודעת WhatsApp" aria-label="WhatsApp"><MessageCircle size={icons ? 15 : 17} />{!icons && <span dir="ltr">WhatsApp</span>}</a>}
    </>
  );
}

// One thing to do: whose lead, what, by when, and the buttons to do it.
function WorkRow({ item, work, showOwner }) {
  const { lead, task, due, kind } = item;
  const { canEdit, rows: userRows } = useUsers();
  const { label: typeLabel } = useTaskTypes();
  const days = due ? dayDiff(due, startOfToday()) : null;
  const late = days != null && days < 0;
  const isCall = kind === "call", ask = !!(task && task.ask), pay = !!task && task.type === REFERRAL_FEE_TYPE && !ask;
  const what = isCall ? typeLabel(CALL_TYPE) : String((task && task.title) || typeLabel(task && task.type));
  const about = [what, Number(lead.amount) > 0 && fmtMoney(lead.amount), lead.track, showOwner && item.owner && ownerLabel(item.owner, userRows)].filter(Boolean);
  const note = isCall ? lastNote(lead.summary) : "";
  const chip = days == null ? "בלי תאריך" : late ? `באיחור ${daysText(-days)}` : days === 0 ? "היום" : days === 1 ? "מחר" : fmtDay(due);
  return (
    <div className="work-row" style={styles.workRow}>
      <div className="work-main" style={{ minWidth: 0 }}>
        <div style={styles.workTop}>
          <button className="work-name" style={styles.workName} onClick={() => work.onOpen(lead)}>{lead.name}</button>
          <span className="work-chip" style={{ ...styles.workChip, ...(late ? styles.workChipLate : days === 0 ? styles.workChipToday : {}) }}>{chip}</span>
        </div>
        <div style={styles.workMeta}>{about.map((x, i) => <React.Fragment key={i}>{i > 0 && " · "}<bdi>{x}</bdi></React.Fragment>)}</div>
        {note && <div style={styles.workNote}>{note}</div>}
      </div>
      <div className="work-btns" style={styles.workBtns}>
        {canEdit && isCall && <button className="work-do" style={{ ...styles.workBtn, ...styles.workDo }} onClick={() => work.onSummary(lead)}>סיכום שיחה</button>}
        {canEdit && ask && (
          <>
            <button className="work-do" style={{ ...styles.workBtn, ...styles.workDo }} onClick={() => work.onFee(lead, FEE_YES)}>כן, מגיעים</button>
            <button style={styles.workBtn} onClick={() => work.onFee(lead, FEE_NO)}>לא מגיעים</button>
          </>
        )}
        {canEdit && !isCall && !ask && <button className="work-do" style={{ ...styles.workBtn, ...styles.workDo }} onClick={() => work.onToggle(lead, task.id)}>{pay ? "שולם" : "בוצע"}</button>}
        {!ask && !pay && <ContactButtons phone={lead.phone} />}
        {canEdit && !ask && (
          <button style={{ ...styles.workBtn, ...styles.workSnooze }} title="דחה יום" aria-label="דחה יום"
            onClick={() => (isCall && lead.next_call ? work.onSnoozeCall(lead) : work.onSnoozeTask(lead, task.id))}><CalendarClock size={17} /><span className="work-snooze-text">דחה יום</span></button>
        )}
      </div>
    </div>
  );
}
// Meetings of today and tomorrow, by the hour.
function Meetings({ leads, who, work, showOwner }) {
  const { rows: userRows } = useUsers();
  const list = leads.filter((l) => isInPlay(l) && belongsTo(who, l.owner) && parseDMY(l.meeting_date))
    .map((lead) => ({ lead, days: dayDiff(parseDMY(lead.meeting_date), startOfToday()), at: clockText(lead.meeting_time) }))
    .filter((x) => x.days === 0 || x.days === 1).sort((a, b) => a.days - b.days || (a.at || "99").localeCompare(b.at || "99"));
  if (!list.length) return null;
  return (
    <section style={{ marginBottom: 22 }}>
      <h2 style={styles.workHead}>{list.every((x) => x.days === 0) ? "פגישות היום" : list.every((x) => x.days === 1) ? "פגישות מחר" : "פגישות היום ומחר"}</h2>
      <div style={styles.workList}>
        {list.map(({ lead, days, at }) => (
          <div key={lead.id} className="work-row" style={styles.workRow}>
            <div className="work-main" style={{ minWidth: 0 }}>
              <div style={styles.workTop}>
                <button className="work-name" style={styles.workName} onClick={() => work.onOpen(lead)}>{lead.name}</button>
                <span className="work-chip" style={{ ...styles.workChip, ...(days === 0 ? styles.workChipToday : {}) }}>{whenText(days)}{at ? ` ב-${at}` : ""}</span>
              </div>
              <div style={styles.workMeta}>{joinBits(["פגישה", Number(lead.amount) > 0 && fmtMoney(lead.amount), lead.track, showOwner && lead.owner && ownerLabel(lead.owner, userRows)])}</div>
            </div>
            <div className="work-btns" style={styles.workBtns}><ContactButtons phone={lead.phone} /></div>
          </div>
        ))}
      </div>
    </section>
  );
}
function WorkList({ title, tone, items, work, showOwner, empty, limit = 8 }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, limit);
  if (!items.length && !empty) return null;
  return (
    <section style={{ marginBottom: 22 }}>
      <h2 style={styles.workHead}><span style={{ color: tone || KAPPA.ink }}>{title}</span>{items.length > 0 && <span style={styles.workCount}>{items.length}</span>}</h2>
      {items.length === 0 ? <div style={styles.workEmpty}>{empty}</div> : (
        <div style={styles.workList}>
          {shown.map((it) => <WorkRow key={it.key} item={it} work={work} showOwner={showOwner} />)}
        </div>
      )}
      {items.length > limit && <button style={styles.callMoreBtn} onClick={() => setAll((v) => !v)}>{all ? "הצג פחות ▲" : `הצג עוד ${items.length - limit} ▼`}</button>}
    </section>
  );
}

// ============ היום שלי ============
// Opens on what has to be done; the numbers come after it.
function Today({ leads, stats, session, name, work, onNumber, onStats, isMobile }) {
  const { scope, pick, who } = useScope(leads, session);
  const { rows: team } = useUsers();
  const items = useMemo(() => workItems(leads, who), [leads, who]);
  const today = startOfToday(), week = addDays(today, 7);
  const late = items.filter((x) => x.due && x.due < today);
  const now = items.filter((x) => x.due && x.due.getTime() === today.getTime());
  const soon = items.filter((x) => x.due && x.due > today && x.due <= week);
  const showOwner = scope === "all";
  // Newest first; leads of the same day fall back to id order (ids are
  // creation times).
  const recent = useMemo(() => newestFirst(leads).slice(0, 6), [leads]);
  const byStage = STAGES.map((s) => ({ ...s, count: leads.filter((l) => l.stage === s.id).length }));
  const most = Math.max(1, ...byStage.map((s) => s.count));
  const first = String(name || "").trim().split(/\s+/)[0];
  return (
    <div>
      <div style={styles.pageHeadRow}>
        <div>
          <h1 style={styles.pageTitle}>היום שלי</h1>
          <p style={{ ...styles.pageSub, marginBottom: 0 }}>{first ? `שלום ${first} · ` : ""}{fmtDay(today)}</p>
        </div>
        {team.filter((u) => u.active).length > 1 && <ScopeToggle scope={scope} pick={pick} />}
      </div>

      <Meetings leads={leads} who={who} work={work} showOwner={showOwner} />
      <WorkList title="באיחור" tone="#B42318" items={late} work={work} showOwner={showOwner} />
      <WorkList title="להיום" items={now} work={work} showOwner={showOwner} empty={late.length ? "אין משהו נוסף להיום." : "אין שיחות או משימות להיום."} />
      <WorkList title="בשבוע הקרוב" items={soon} work={work} showOwner={showOwner} limit={5} empty={items.length ? "" : "גם בשבוע הקרוב אין כלום. שיחה הבאה או משימה נקבעות בכרטיס הליד."} />

      <h2 style={{ ...styles.workHead, marginTop: 30 }}>המספרים</h2>
      <div style={styles.kpiRow} className="kpi-row">
        <Kpi icon={<Users size={20} />} tint={KAPPA.action} label="לידים פעילים" value={stats.total} onClick={() => onNumber(FUNNEL_STAGES)} />
        <Kpi icon={<CheckCircle2 size={20} />} tint="#047857" label="אמרו כן ל-Kappa" value={stats.interested} onClick={() => onNumber(["interested"])} />
        <Kpi icon={<TrendingUp size={20} />} tint="#6D28D9" label="פוטנציאל בלידים הפעילים" value={fmtMoney(stats.pipeline)} onClick={() => onNumber(FUNNEL_STAGES)} />
        <Kpi icon={<Wallet size={20} />} tint="#B45309" label="אמרו כן וסגרו" value={fmtMoney(stats.committed)} onClick={() => onNumber(["interested", "closed"])} />
        <Kpi icon={<Clock size={20} />} tint="#B42318" label={`תקועים מעל ${STAGE_AGE_LIMIT} יום`} value={stats.stuck} onClick={() => onNumber(FUNNEL_STAGES, true)} />
      </div>
      <div style={styles.dashGrid} className="dash-grid">
        <div style={styles.card}>
          <div style={styles.cardHead}><h3 style={styles.cardTitle}>לידים לפי שלב</h3><button style={styles.linkBtn} onClick={onStats}>לכל הנתונים <ArrowLeft size={15} /></button></div>
          <div style={{ padding: "8px 4px" }}>
            {byStage.map((s) => (
              <button key={s.id} className="row-btn" style={styles.barRowBtn} onClick={() => onNumber([s.id])} title={`הצג את הלידים בשלב ${s.label}`}>
                <span style={styles.barLabel}>{s.label}</span>
                <span style={styles.barTrack}><span style={{ ...styles.barFill, display: "block", width: `${(s.count / most) * 100}%`, background: s.color }} /></span>
                <span style={styles.barCount}>{s.count}</span>
              </button>
            ))}
          </div>
        </div>
        <div style={styles.card}>
          <div style={styles.cardHead}><h3 style={styles.cardTitle}>לידים אחרונים</h3></div>
          {recent.map((l) => {
            const st = stageOf(l.stage);
            return (
              <button key={l.id} className="row-btn" style={styles.recentRowLg} onClick={() => work.onOpen(l)}>
                {!isMobile && <span style={{ ...styles.avatarDash, background: st.soft, color: st.text }}>{initials(l.name)}</span>}
                <span style={{ flex: 1, minWidth: 0, textAlign: "right" }}>
                  <span style={{ ...styles.recentNameLg, display: "block" }}>{l.name}</span>
                  <span style={{ ...styles.recentMetaLg, display: "block" }}>{[l.campaign, Number(l.amount) > 0 && fmtMoney(l.amount), l.created_at].filter(Boolean).map((x, i) => <React.Fragment key={i}>{i > 0 && " · "}<bdi>{x}</bdi></React.Fragment>)}</span>
                </span>
                <StageChip stage={st} />
                <ChevronLeft size={16} color="#94A3B8" />
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
// Newest lead first. created_at has no hour, so leads of the same day go by id
// (ids are creation times); a lead with no date goes last.
const newestFirst = (arr) => [...arr].sort((a, b) => {
  const da = parseDMY(a.created_at), db = parseDMY(b.created_at);
  if (da && db && da - db !== 0) return db - da;
  if (!!da !== !!db) return da ? -1 : 1;
  return String(b.id).localeCompare(String(a.id), undefined, { numeric: true });
});
// In "סגר" the last one to close comes first. When only the day is known (it was
// closed on another device a moment ago), the lead counts as the last of that day.
const closedMoment = (l) => {
  const day = parseDMY(l.stage_since || l.created_at);
  return l.stage_at || (day ? addDays(day, 1).getTime() - 1 : 0);
};
const lastClosedFirst = (arr) => newestFirst(arr).sort((a, b) => closedMoment(b) - closedMoment(a));
// The number shrinks to the width of its card instead of breaking into two lines.
function Kpi({ icon, tint, label, value, onClick }) {
  const isMobile = useIsMobile();
  const len = String(typeof value === "string" || typeof value === "number" ? value : "").length;
  const size = !isMobile ? (len > 11 ? 24 : 30) : len > 10 ? 18 : len > 8 ? 20 : len > 6 ? 23 : 27;
  return (
    <div style={styles.kpi} className={onClick ? "kpi-clickable" : ""} onClick={onClick} role={onClick ? "button" : undefined} tabIndex={onClick ? 0 : undefined}
      onKeyDown={onClick ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(); } } : undefined}>
      <div style={{ ...styles.kpiIcon, background: tint + "18", color: tint }}>{icon}</div>
      <div style={{ ...styles.kpiValue, fontSize: size, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{value}</div>
      <div style={styles.kpiLabel}>{label}</div>
    </div>
  );
}

// ============ Leads-screen filters ============
// Compact ISO date input for filter popovers. Uses the same local-state
// pattern as DateField (see above) so a half-typed year doesn't wipe the
// day/month already entered — here there's no dd/mm/yyyy conversion since
// the filter state itself just stores plain ISO strings.
function FilterDateInput({ value, onChange }) {
  const [local, setLocal] = useState(value || "");
  const focusedRef = useRef(false);
  useEffect(() => { if (!focusedRef.current) setLocal(value || ""); }, [value]);
  return (
    <input
      type="date"
      value={local}
      dir="ltr"
      style={styles.filterDateInput}
      onFocus={() => { focusedRef.current = true; }}
      onChange={(e) => {
        const v = e.target.value;
        setLocal(v);
        if (DATE_COMPLETE.test(v)) onChange(v);
      }}
      onBlur={() => {
        focusedRef.current = false;
        if (!DATE_COMPLETE.test(local) && local !== (value || "")) { setLocal(""); onChange(""); }
      }}
    />
  );
}

function PipelineFilterBar({ filters, onChange, isMobile, allLeads = [] }) {
  const [open, setOpen] = useState(null); // null | 'created' | 'other' | 'stage' | 'campaign' | 'all' (phone)
  const { all: knownCampaigns } = useCampaigns();
  // Every campaign in the managed list, plus any free-text campaign actually
  // carried by a lead (the "אחר" option), so no lead is unreachable by filter.
  const campaignOptions = useMemo(() => {
    const counts = {};
    allLeads.forEach((l) => { const k = campaignKey(l); counts[k] = (counts[k] || 0) + 1; });
    const names = knownCampaigns.slice();
    Object.keys(counts).forEach((k) => { if (k !== NO_CAMPAIGN && !names.includes(k)) names.push(k); });
    const out = names.map((n) => ({ id: n, label: n, count: counts[n] || 0 }));
    if (counts[NO_CAMPAIGN]) out.push({ id: NO_CAMPAIGN, label: "ללא קמפיין", count: counts[NO_CAMPAIGN] });
    return out;
  }, [allLeads, knownCampaigns]);
  const wrapRef = useRef(null);
  useEffect(() => {
    if (!open || open === "all") return undefined;
    const onDocDown = (e) => { if (wrapRef.current && !wrapRef.current.contains(e.target)) setOpen(null); };
    document.addEventListener("mousedown", onDocDown);
    return () => document.removeEventListener("mousedown", onDocDown);
  }, [open]);

  const hasCreated = !!(filters.createdFrom || filters.createdTo);
  const hasOther = !!(filters.dateFrom || filters.dateTo);
  const hasStages = filters.stages.length > 0;
  const hasCampaigns = filters.campaigns.length > 0;
  const active = [hasCreated, hasOther, hasStages, hasCampaigns, filters.stuck].filter(Boolean).length;
  const dateFieldLabel = (DATE_FILTER_FIELDS.find((f) => f.id === filters.dateField) || DATE_FILTER_FIELDS[0]).label;
  const toggleIn = (key, id) => onChange((f) => ({ ...f, [key]: f[key].includes(id) ? f[key].filter((x) => x !== id) : [...f[key], id] }));
  const clearAll = () => onChange(() => EMPTY_FILTERS);
  const range = (from, to) => (
    <div style={styles.filterPopRow}>
      <div style={styles.filterPopField}>
        <label style={styles.filterPopLabel}>מתאריך</label>
        <FilterDateInput value={filters[from]} onChange={(v) => onChange((f) => ({ ...f, [from]: v }))} />
      </div>
      <div style={styles.filterPopField}>
        <label style={styles.filterPopLabel}>עד תאריך</label>
        <FilterDateInput value={filters[to]} onChange={(v) => onChange((f) => ({ ...f, [to]: v }))} />
      </div>
    </div>
  );
  const clear = (on, patch) => on && <button style={styles.filterPopClear} onClick={() => onChange((f) => ({ ...f, ...patch }))}>נקה</button>;
  const boxes = {
    created: <>{range("createdFrom", "createdTo")}{clear(hasCreated, { createdFrom: "", createdTo: "" })}</>,
    other: (
      <>
        <div style={styles.filterPopField}>
          <label style={styles.filterPopLabel}>לפי שדה</label>
          <select style={styles.filterPopSelect} value={filters.dateField} onChange={(e) => onChange((f) => ({ ...f, dateField: e.target.value }))}>
            {DATE_FILTER_FIELDS.map((d) => <option key={d.id} value={d.id}>{d.label}</option>)}
          </select>
        </div>
        {range("dateFrom", "dateTo")}{clear(hasOther, { dateFrom: "", dateTo: "" })}
      </>
    ),
    stage: (
      <>
        {STAGES.map((s) => (
          <label key={s.id} style={styles.filterCheckRow}>
            <input type="checkbox" checked={filters.stages.includes(s.id)} onChange={() => toggleIn("stages", s.id)} />
            <span style={{ ...styles.filterCheckDot, background: s.color }} />{s.label}
          </label>
        ))}
        {clear(hasStages, { stages: [] })}
      </>
    ),
    campaign: (
      <>
        {campaignOptions.map((c) => (
          <label key={c.id} style={styles.filterCheckRow}>
            <input type="checkbox" checked={filters.campaigns.includes(c.id)} onChange={() => toggleIn("campaigns", c.id)} />
            <span style={{ flex: 1 }}>{c.label}</span>
            <span style={styles.filterCheckCount}>{c.count}</span>
          </label>
        ))}
        {clear(hasCampaigns, { campaigns: [] })}
      </>
    ),
  };
  const stuckLabel = `תקועים מעל ${STAGE_AGE_LIMIT} יום`;

  if (isMobile) {
    const count = filterLeads(allLeads, filters).length;
    return (
      <div style={styles.filterBar}>
        <button style={{ ...styles.filterBtn, ...(active ? styles.filterBtnActive : {}) }} onClick={() => setOpen("all")}><SlidersHorizontal size={16} /> סינון{active ? ` (${active})` : ""}</button>
        {active > 0 && <button style={styles.filterClearAll} onClick={clearAll}>נקה סינון</button>}
        {open === "all" && (
          <Dialog title="סינון לידים" onClose={() => setOpen(null)}>
            <div style={styles.dialogLabel}>שלב</div>{boxes.stage}
            <label style={{ ...styles.filterCheckRow, marginTop: 8 }}><input type="checkbox" checked={filters.stuck} onChange={() => onChange((f) => ({ ...f, stuck: !f.stuck }))} />{stuckLabel}</label>
            <div style={styles.dialogLabel}>קמפיין</div>{boxes.campaign}
            <div style={styles.dialogLabel}>תאריך יצירה</div>{boxes.created}
            <div style={styles.dialogLabel}>תאריך אחר</div>{boxes.other}
            <div style={{ ...styles.dialogBtns, position: "sticky", bottom: -18, margin: "18px -22px -18px", padding: "10px 22px 18px", background: "#fff", borderTop: "1px solid #EEF2F6" }}>
              <MainBtn onClick={() => setOpen(null)}>{count === 0 ? "אין לידים מתאימים" : `הצג ${countOf(count, "ליד אחד", "לידים")}`}</MainBtn>
            </div>
          </Dialog>
        )}
      </div>
    );
  }
  const pop = (id, icon, label, on) => (
    <div style={styles.filterBtnWrap}>
      <button aria-expanded={open === id} style={{ ...styles.filterBtn, ...(on ? styles.filterBtnActive : {}) }} onClick={() => setOpen(open === id ? null : id)}>{icon}{label}</button>
      {open === id && <div style={{ ...styles.filterPopover, ...(id === "campaign" ? { maxHeight: 340, overflowY: "auto" } : {}) }}>{boxes[id]}</div>}
    </div>
  );
  return (
    <div style={styles.filterBar} ref={wrapRef}>
      {pop("stage", <LayoutGrid size={15} />, `שלב${hasStages ? ` (${filters.stages.length})` : ""}`, hasStages)}
      {pop("campaign", <Megaphone size={15} />, `קמפיין${hasCampaigns ? ` (${filters.campaigns.length})` : ""}`, hasCampaigns)}
      {pop("created", <CalendarClock size={15} />, "תאריך יצירה", hasCreated)}
      {pop("other", <CalendarClock size={15} />, hasOther ? `תאריך: ${dateFieldLabel}` : "תאריך אחר", hasOther)}
      <button aria-pressed={filters.stuck} style={{ ...styles.filterBtn, ...(filters.stuck ? styles.filterBtnActive : {}) }} onClick={() => onChange((f) => ({ ...f, stuck: !f.stuck }))}>
        <Clock size={15} />{stuckLabel}
      </button>
      {active > 0 && <button style={styles.filterClearAll} onClick={clearAll}>נקה סינון</button>}
    </div>
  );
}

// ============ Pipeline ============
const BOARD_FIT_KEY = "kappa_board_fit";
const CLOSED_SHOWN = 5; // cards a column shows before "הצג עוד"
const callSoon = (lead) => {
  const d = parseDMY(lead.next_call);
  return isInPlay(lead) && !!d && d <= addDays(startOfToday(), 7);
};
function Pipeline({ leads, allLeads = [], mode, setMode, onOpen, onMove, onSave, canEdit, setDragId, isMobile, filters, onFiltersChange, work }) {
  const [drag, setDrag] = useState(null); // { id, x, y, w, offX, offY, lead }
  const [overStage, setOverStage] = useState(null);
  const [expanded, setExpanded] = useState({}); // { [stageId]: true } → show all cards
  const board = useRef(null);
  // "Fit to screen": all seven columns share the available width (no sideways
  // scrolling) and the cards drop to their essentials. Remembered per browser.
  const [fitRaw, setFitRaw] = useState(() => { try { return localStorage.getItem(BOARD_FIT_KEY) === "1"; } catch { return false; } });
  const fit = fitRaw && !isMobile;
  const toggleFit = () => setFitRaw((v) => {
    const next = !v;
    try { localStorage.setItem(BOARD_FIT_KEY, next ? "1" : "0"); } catch { /* per-browser convenience only */ }
    return next;
  });

  // Pointer-based drag (RTL-safe). While a card is held near an edge the board,
  // and the page, scroll by themselves, so every column can be reached.
  const pointer = useRef(null);
  const over = useRef(null);
  const dragging = !!drag;
  useEffect(() => {
    if (!dragging) return undefined;
    let frame = 0;
    const look = () => {
      const { x, y } = pointer.current;
      const el = document.elementFromPoint(x, y);
      const col = el && el.closest ? el.closest("[data-stage]") : null;
      const id = col ? col.getAttribute("data-stage") : null;
      if (id !== over.current) { over.current = id; setOverStage(id); }
    };
    const pull = (pos, from, to) => { // how hard an edge pulls: 0 in the middle, up to 1 at the edge
      const zone = 90;
      if (pos < from + zone) return -Math.min(1, (from + zone - pos) / zone);
      if (pos > to - zone) return Math.min(1, (pos - (to - zone)) / zone);
      return 0;
    };
    const step = () => {
      const p = pointer.current, b = board.current;
      if (p && b) {
        const r = b.getBoundingClientRect();
        const dx = pull(p.x, Math.max(0, r.left), Math.min(window.innerWidth, r.right));
        const dy = pull(p.y, 0, window.innerHeight);
        if (dx) b.scrollLeft += dx * 16;
        const page = b.closest("[data-page]");
        if (dy && page) page.scrollTop += dy * 10;
        if (dx || dy) look();
      }
      frame = requestAnimationFrame(step);
    };
    const onMoveEvt = (e) => {
      pointer.current = { x: e.clientX, y: e.clientY };
      setDrag((d) => (d ? { ...d, x: e.clientX, y: e.clientY } : d));
      look();
    };
    const finish = (drop) => {
      const target = over.current;
      over.current = null;
      setOverStage(null);
      setDrag(null);
      document.body.style.userSelect = "";
      if (drop && target && target !== drag.lead.stage) onMove(drag.id, target);
    };
    const onUp = () => finish(true);
    const onKey = (e) => { if (e.key === "Escape") finish(false); };
    window.addEventListener("pointermove", onMoveEvt);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("keydown", onKey);
    frame = requestAnimationFrame(step);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", onMoveEvt);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("keydown", onKey);
    };
  }, [dragging]); // eslint-disable-line react-hooks/exhaustive-deps

  const startDrag = (e, lead) => {
    const rect = e.currentTarget.getBoundingClientRect();
    document.body.style.userSelect = "none";
    pointer.current = { x: e.clientX, y: e.clientY };
    setDrag({ id: lead.id, lead, x: e.clientX, y: e.clientY, w: rect.width, offX: e.clientX - rect.left, offY: e.clientY - rect.top });
  };

  return (
    <div>
      <div style={styles.pipeHead}>
        <div style={styles.pipeHeadMain}>
          <div>
            <h1 style={styles.pageTitle}>לידים</h1>
            {!isMobile && <p style={{ ...styles.pageSub, marginBottom: 0 }}>{mode === "kanban" ? (canEdit ? "גוררים כרטיס לעמודה אחרת כדי לשנות שלב" : "לחיצה על כרטיס פותחת את הליד") : "לחיצה על כותרת עמודה ממיינת לפיה"}</p>}
          </div>
          <PipelineFilterBar filters={filters} onChange={onFiltersChange} isMobile={isMobile} allLeads={allLeads} />
        </div>
        <div style={styles.pipeHeadTools}>
          {mode === "kanban" && !isMobile && (
            <button onClick={toggleFit} style={{ ...styles.fitBtn, ...(fit ? styles.fitBtnActive : {}) }}
              title={fit ? "חזרה לעמודות ברוחב מלא" : "הקטן את העמודות כך שכל השלבים ייראו במסך בלי גלילה לצדדים"}
              aria-pressed={fit}>
              {fit ? <Maximize2 size={15} /> : <Minimize2 size={15} />}
              {fit ? "תצוגה רגילה" : "כל השלבים במסך"}
            </button>
          )}
          <div style={styles.viewToggle}>
            <button onClick={() => setMode("kanban")} aria-pressed={mode === "kanban"} style={{ ...styles.toggleBtn, ...(mode === "kanban" ? styles.toggleActive : {}) }}>
              <LayoutGrid size={16} /> לוח
            </button>
            <button onClick={() => setMode("list")} aria-pressed={mode === "list"} style={{ ...styles.toggleBtn, ...(mode === "list" ? styles.toggleActive : {}) }}>
              <List size={16} /> רשימה
            </button>
          </div>
        </div>
      </div>

      {mode === "kanban" ? (
        <div ref={board} style={{ ...styles.board, ...(fit ? styles.boardFit : {}) }}>
          {STAGES.map((stage) => {
            const all = (stage.id === "closed" ? lastClosedFirst : newestFirst)(leads.filter((l) => l.stage === stage.id));
            const sum = all.reduce((s, l) => s + (Number(l.amount) || 0), 0);
            const isOpen = !!expanded[stage.id];
            // The newest lead always comes first (in "סגר", the last to close). An
            // older one with a call in the coming week (or overdue) keeps its place
            // but is never folded away.
            const items = isOpen ? all : all.filter((l, i) => i < CLOSED_SHOWN || callSoon(l));
            const hidden = all.length - items.length;
            const isOver = overStage === stage.id && drag;
            return (
              <div key={stage.id} className="col" data-stage={stage.id}
                style={{ ...styles.col, ...(fit ? styles.colFit : {}), background: isOver ? stage.soft : (stage.muted ? "#F3F5F8" : "#EFF2F6"), outline: isOver ? `2px dashed ${stage.color}` : "none" }}>
                <div style={{ ...styles.colHead, ...(fit ? styles.colHeadFit : {}) }}>
                  <span style={{ ...styles.colDot, background: stage.color, flexShrink: 0 }} />
                  <span style={{ ...styles.colTitle, ...(fit ? styles.colTitleFit : {}) }} title={stage.label}>{stage.label}</span>
                  <span style={{ ...styles.colCount, ...(fit ? styles.colCountFit : {}) }}>{all.length}</span>
                </div>
                {sum > 0 && <div style={{ ...styles.colSum, ...(fit ? styles.colSumFit : {}) }}>{fmtMoney(sum)}</div>}
                <div style={styles.colBody}>
                  {items.map((l) => (
                    <LeadCard key={l.id} lead={l} stage={stage} compact={fit} canDrag={canEdit && !isMobile} canEdit={canEdit}
                      onClick={() => onOpen(l)} onDragStart={(e) => startDrag(e, l)} dragging={!!drag && drag.id === l.id} work={work} />
                  ))}
                  {all.length === 0 && <div style={styles.emptyCol}>{canEdit && !isMobile ? "גרור לכאן" : "אין לידים"}</div>}
                  {(hidden > 0 || (isOpen && all.length > CLOSED_SHOWN)) && (
                    <button style={styles.expandBtn} onClick={() => setExpanded((p) => ({ ...p, [stage.id]: !isOpen }))}>
                      {isOpen ? "הצג פחות ▲" : `הצג עוד ${hidden} ▼`}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <ListView leads={leads} onOpen={onOpen} onMove={onMove} onSave={onSave} canEdit={canEdit} isMobile={isMobile} work={work} stagesPicked={filters.stages} />
      )}

      {drag && (
        <div style={{
          position: "fixed", left: drag.x - drag.offX, top: drag.y - drag.offY,
          width: drag.w, pointerEvents: "none", zIndex: 999, opacity: 0.92,
          transform: "rotate(2deg)", boxShadow: "0 12px 30px rgba(0,0,0,0.25)",
        }}>
          <div style={{ ...styles.leadCard, borderRightColor: stageOf(drag.lead.stage).color, background: "#fff" }}>
            <div style={styles.leadCardTop}>
              <div style={{ ...styles.avatarSm, background: stageOf(drag.lead.stage).soft, color: stageOf(drag.lead.stage).text }}>{initials(drag.lead.name)}</div>
              <span style={styles.leadName}>{drag.lead.name}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// Every lead in the current filter, not grouped by stage: who is owed a call,
// who is the biggest, who went quiet. Leads still in play come first; closed
// and lost ones wait folded at the end, unless they were asked for by filter.
function ListView({ leads, onOpen, onMove, onSave, canEdit, isMobile, work, stagesPicked }) {
  const [sort, setSort] = useState({ key: "next_call", dir: "asc" });
  const asked = stagesPicked.some((s) => OUT_OF_PLAY_STAGES.includes(s));
  const [openDone, setOpenDone] = useState(false);
  const cols = [
    { key: "name", label: "שם" },
    { key: "stage", label: "שלב" },
    { key: "campaign", label: "קמפיין" },
    { key: "amount", label: "גובה השקעה" },
    { key: "next_call", label: "שיחה הבאה" },
    { key: "last_contact", label: "קשר אחרון" },
    { key: "age", label: "ימים בשלב" },
  ];
  const valueOf = (l, k) => {
    if (k === "amount") return Number(l.amount) || 0;
    if (k === "age") { const d = daysInStage(l); return d == null ? -1 : d; }
    if (k === "stage") return STAGES.findIndex((st) => st.id === l.stage);
    if (k === "next_call" || k === "last_contact") {
      const d = k === "next_call" && !isInPlay(l) ? null : parseDMY(l[k]);
      return d ? d.getTime() : Infinity; // undated rows sink to the bottom
    }
    return String(l[k] || "");
  };
  const order = (list) => {
    const dir = sort.dir === "asc" ? 1 : -1;
    return newestFirst(list).sort((a, b) => {
      const va = valueOf(a, sort.key), vb = valueOf(b, sort.key);
      if (va === vb) return 0;
      if (va === Infinity) return 1;
      if (vb === Infinity) return -1;
      if (typeof va === "string") return va.localeCompare(vb, "he") * dir;
      return (va < vb ? -1 : 1) * dir;
    });
  };
  const toggle = (k) => setSort((p) => (p.key === k
    ? { key: k, dir: p.dir === "asc" ? "desc" : "asc" }
    : { key: k, dir: (k === "amount" || k === "age") ? "desc" : "asc" }));
  if (!leads.length) return <div style={styles.lTableEmpty}>אין לידים שתואמים לסינון.</div>;

  const live = order(leads.filter(isInPlay)), done = order(leads.filter((l) => !isInPlay(l)));
  const showDone = asked || openDone || !live.length;
  const doneBar = done.length > 0 && !asked && live.length > 0 && (
    <button style={styles.doneBar} onClick={() => setOpenDone((v) => !v)} aria-expanded={showDone}>
      <ChevronDown size={17} style={{ transform: showDone ? "none" : "rotate(90deg)", transition: "transform .15s" }} /> סגרו או לא ממשיכים ({done.length})
    </button>
  );
  const call = (l) => (isInPlay(l) ? l.next_call || "" : "");

  if (isMobile) {
    const line = (l) => {
      const st = stageOf(l.stage), d = parseDMY(call(l));
      return (
        <div key={l.id} style={styles.mRow}>
          <button style={styles.mRowMain} onClick={() => onOpen(l)}>
            <span style={styles.mRowName}>{l.name}</span>
            <span style={styles.mRowMeta}>
              <StageChip stage={st} />
              {d && <span style={{ color: isCallDue(l) ? "#B42318" : KAPPA.sub, fontWeight: isCallDue(l) ? 700 : 500 }}>{whenText(dayDiff(d, startOfToday()))}</span>}
              {Number(l.amount) > 0 && <span>{fmtMoney(l.amount)}</span>}
            </span>
          </button>
          <ContactButtons phone={l.phone} icons />
        </div>
      );
    };
    return (
      <div style={styles.mList}>
        {live.map(line)}
        {doneBar}
        {showDone && done.map(line)}
      </div>
    );
  }

  const row = (l) => {
    const st = stageOf(l.stage), due = isCallDue(l), age = daysInStage(l), stuck = isStuck(l), inPlay = isInPlay(l);
    return (
      <tr key={l.id} className="table-row" style={styles.lTr} onClick={() => onOpen(l)}>
        <td style={styles.lTd}>
          <div style={styles.lTdName}>
            <div style={{ ...styles.avatarSm, background: st.soft, color: st.text }}>{initials(l.name)}</div>
            <span style={styles.leadName}>{l.name}</span>
          </div>
        </td>
        <td style={styles.lTd} onClick={(e) => e.stopPropagation()}>
          {canEdit ? (
            <select value={l.stage} onChange={(e) => onMove(l.id, e.target.value)} style={{ ...styles.stageSelect, color: st.text }} aria-label={`שלב עבור ${l.name}`}>
              {STAGES.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}
            </select>
          ) : <StageChip stage={st} />}
        </td>
        <td style={{ ...styles.lTd, color: KAPPA.sub }}>
          {l.campaign || "—"}
          {referrerOf(l) && <span style={styles.lReferrer}> · {referrerOf(l)}</span>}
        </td>
        <td style={{ ...styles.lTd, fontWeight: 700, direction: "ltr", textAlign: "right", fontVariantNumeric: "tabular-nums" }}>{fmtMoney(l.amount)}</td>
        <td style={{ ...styles.lTd, color: due ? "#B42318" : KAPPA.graphite, fontWeight: due ? 700 : 500 }} onClick={(e) => e.stopPropagation()}>
          {!inPlay ? "—" : canEdit
            ? <InlineDate value={l.next_call || ""} onCommit={(v) => onSave(l.id, { next_call: v })} />
            : (l.next_call || "—")}
        </td>
        <td style={{ ...styles.lTd, color: KAPPA.sub }} onClick={(e) => e.stopPropagation()}>
          {canEdit
            ? <InlineDate value={l.last_contact || ""} onCommit={(v) => onSave(l.id, { last_contact: v })} />
            : (l.last_contact || "—")}
        </td>
        <td style={styles.lTd}>
          {age == null ? "—" : <span style={{ ...styles.ageTag, ...(stuck ? styles.ageTagStuck : {}) }}>{age}</span>}
        </td>
        <td style={styles.lTd} onClick={(e) => e.stopPropagation()}>
          <div style={styles.quickRow}>
            <ContactButtons phone={l.phone} icons />
            {canEdit && inPlay && <button style={styles.iconAct} onClick={() => work.onSummary(l)} title="סיכום שיחה" aria-label="סיכום שיחה"><Pencil size={15} /></button>}
            {canEdit && inPlay && <button style={styles.iconAct} onClick={() => work.onSnoozeCall(l)} title="דחה את השיחה ביום" aria-label="דחה יום"><CalendarClock size={15} /></button>}
          </div>
        </td>
      </tr>
    );
  };
  return (
    <div style={styles.lTableWrap}>
      <table style={styles.lTable}>
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c.key} style={styles.lTh} scope="col" aria-sort={sort.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
                <button style={styles.lThBtn} onClick={() => toggle(c.key)} aria-label={`מיין לפי ${c.label}`}>
                  {c.label}<span style={styles.lThArrow}>{sort.key === c.key ? (sort.dir === "asc" ? "▲" : "▼") : ""}</span>
                </button>
              </th>
            ))}
            <th style={styles.lTh} scope="col"><span style={styles.lThStatic}>פעולות</span></th>
          </tr>
        </thead>
        <tbody>
          {live.map(row)}
          {doneBar && <tr><td colSpan={cols.length + 1} style={{ padding: 0 }}>{doneBar}</td></tr>}
          {showDone && done.map(row)}
        </tbody>
      </table>
    </div>
  );
}

function LeadCard({ lead, stage, onClick, onDragStart, dragging, canDrag, canEdit, compact, work }) {
  const inPlay = isInPlay(lead), due = isCallDue(lead), age = daysInStage(lead), stuck = isStuck(lead);
  const start = useRef(null), moved = useRef(false);
  // A mouse press that travels a little becomes a drag. A finger never drags:
  // it scrolls, and the stage is changed inside the lead.
  const onDown = (e) => {
    moved.current = false;
    if (!canDrag || e.pointerType === "touch" || (e.button != null && e.button !== 0)) return;
    start.current = { x: e.clientX, y: e.clientY };
    const held = { currentTarget: e.currentTarget, clientX: e.clientX, clientY: e.clientY };
    const onMove = (ev) => {
      if (Math.abs(ev.clientX - held.clientX) > 5 || Math.abs(ev.clientY - held.clientY) > 5) { moved.current = true; stop(); onDragStart(held); }
    };
    const stop = () => { window.removeEventListener("pointermove", onMove); window.removeEventListener("pointerup", stop); start.current = null; };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", stop);
  };
  const actions = (
    <>
      <ContactButtons phone={lead.phone} icons stop />
      {canEdit && inPlay && <button style={styles.iconAct} title="סיכום שיחה" aria-label="סיכום שיחה" onClick={(e) => { e.stopPropagation(); work.onSummary(lead); }}><Pencil size={15} /></button>}
      {canEdit && inPlay && <button style={styles.iconAct} title="דחה את השיחה ביום" aria-label="דחה יום" onClick={(e) => { e.stopPropagation(); work.onSnoozeCall(lead); }}><CalendarClock size={15} /></button>}
    </>
  );
  return (
    <div className="lead-card" onPointerDown={onDown} onClick={() => { if (!moved.current) onClick(); }}
      role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) onClick(); }}
      title={compact ? lead.name : undefined}
      style={{ ...styles.leadCard, ...(compact ? styles.leadCardFit : {}), opacity: dragging ? 0.35 : 1, borderRightColor: stage.color }}>
      <div style={{ ...styles.leadCardTop, ...(compact ? styles.leadCardTopFit : {}) }}>
        {!compact && <div style={{ ...styles.avatarSm, background: stage.soft, color: stage.text }}>{initials(lead.name)}</div>}
        <span style={{ ...styles.leadName, ...(compact ? styles.leadNameFit : {}) }}>{lead.name}</span>
      </div>
      {!compact && lastNote(lead.summary) && <p style={styles.leadSummary}>{lastNote(lead.summary)}</p>}
      <div style={{ ...styles.leadTags, ...(compact ? styles.leadTagsFit : {}) }}>
        {Number(lead.amount) > 0 && <span style={styles.leadTag} dir="ltr">${Math.round(Number(lead.amount) / 1000)}K</span>}
        {!compact && lead.track && <span style={styles.leadTag}>{lead.track}</span>}
        {lead.stage === "lost" && lead.lost_reason && <span style={{ ...styles.leadTag, ...styles.leadTagBad }}>{lead.lost_reason}</span>}
        {stuck && <span style={{ ...styles.leadTag, ...styles.leadTagBad }}>{compact ? `${age} ימ׳` : `${age} ימים בשלב`}</span>}
        {lead.stage === "future" && !parseDMY(lead.next_call) && <span style={{ ...styles.leadTag, ...styles.leadTagBad }}>{compact ? "אין מועד" : "אין מועד לשיחה הבאה"}</span>}
      </div>
      <div style={{ ...styles.leadFoot, ...(compact ? styles.leadFootFit : {}) }}>
        <span style={{ ...styles.leadCampaign, ...styles.ellipsis }}>{lead.campaign}</span>
        {inPlay && lead.next_call && (
          <span style={{ ...styles.leadCall, color: due ? "#B42318" : KAPPA.sub }} title="השיחה הבאה">
            <Clock size={13} /> {lead.next_call}
          </span>
        )}
      </div>
      {compact
        ? <div className="card-quick" style={styles.quickFloat} onPointerDown={(e) => e.stopPropagation()}>{actions}</div>
        : <div style={styles.cardActs} onPointerDown={(e) => e.stopPropagation()}>{actions}</div>}
    </div>
  );
}

// ============ Users ============
// The team roster. Google sign-in still decides who may reach the app at all
// (domain check); this screen decides what each person can do inside it and who
// can be assigned leads and tasks.
function UsersAdmin({ session, flash, leads }) {
  const { rows, state, save, remove, me, isAdmin } = useUsers();
  const [form, setForm] = useState({ email: "", name: "", role: "sales" });
  const [busy, setBusy] = useState("");
  const [saving, setSaving] = useState(false);
  // Inline rename of the display name. The email is the key the sheet row is
  // matched on, so it can't be edited here — changing it would create a second
  // row rather than rename the existing one.
  const [editEmail, setEditEmail] = useState("");
  const [nameDraft, setNameDraft] = useState("");
  const [confirmDel, setConfirmDel] = useState("");

  // How much of the pipeline each person is carrying — the number that makes
  // deactivating someone a decision rather than a click.
  const load = useMemo(() => {
    const out = {};
    leads.forEach((l) => {
      const o = String(l.owner || "").toLowerCase();
      if (!o) return;
      out[o] = out[o] || { leads: 0, tasks: 0 };
      out[o].leads++;
    });
    leads.forEach((l) => parseTasks(l).forEach((t) => {
      if (t.done) return;
      if (t.type === CALL_TYPE && !isInPlay(l)) return;
      const o = String(t.owner || l.owner || "").toLowerCase();
      if (!o) return;
      out[o] = out[o] || { leads: 0, tasks: 0 };
      out[o].tasks++;
    }));
    return out;
  }, [leads]);

  const unassigned = leads.filter((l) => !String(l.owner || "").trim()).length;

  const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(form.email.trim());
  const domainOk = form.email.trim().toLowerCase().endsWith("@" + ALLOWED_DOMAIN);
  const exists = rows.some((u) => u.email === form.email.trim().toLowerCase());

  const addUser = async () => {
    if (!emailOk || !domainOk || exists || saving) return;
    setSaving(true);
    const ok = await save({ email: form.email.trim(), name: form.name.trim(), role: form.role, active: true, created_at: todayStr() });
    setSaving(false);
    if (ok) { setForm({ email: "", name: "", role: "sales" }); flash("המשתמש נוסף"); }
    else flash("הוספת המשתמש נכשלה", "err");
  };

  const patch = async (row, changes) => {
    setBusy(row.email);
    const ok = await save({ ...row, ...changes });
    setBusy("");
    flash(ok ? "המשתמש עודכן" : "העדכון נכשל", ok ? "ok" : "err");
  };

  const commitName = async (row) => {
    const name = nameDraft.trim();
    setEditEmail("");
    if (name === String(row.name || "").trim()) return;
    await patch(row, { name });
  };

  // Deleting removes the row outright, so the button asks once first. Guarded
  // against the two cases that would lock someone out: removing yourself, and
  // removing the only active admin.
  const removeRow = async (row) => {
    if (confirmDel !== row.email) { setConfirmDel(row.email); return; }
    setConfirmDel("");
    setBusy(row.email);
    const ok = await remove(row.email);
    setBusy("");
    flash(ok ? "המשתמש נמחק" : "המחיקה נכשלה", ok ? "ok" : "err");
  };

  return (
    <div>
      <h1 style={styles.pageTitle}>משתמשים</h1>
      <p style={styles.pageSub}>מי נכנס למערכת, באיזה תפקיד, ועל מה הוא אחראי</p>

      <div style={styles.kpiRow} className="kpi-row">
        <Kpi icon={<Users size={20} />} tint={KAPPA.teal} label="משתמשים פעילים" value={rows.filter((u) => u.active).length} />
        <Kpi icon={<UserCog size={20} />} tint="#6366F1" label="מנהלים" value={rows.filter((u) => u.active && u.role === "admin").length} />
        <Kpi icon={<AlertCircle size={20} />} tint="#F59E0B" label="לידים בלי אחראי" value={unassigned} />
      </div>

      <div style={styles.card}>
        <div style={styles.cardHead}>
          <h3 style={styles.cardTitle}>הוספת משתמש</h3>
          <span style={styles.cardHint}>רק כתובות <bdi dir="ltr">{"@" + ALLOWED_DOMAIN}</bdi>. הכניסה עצמה נעשית דרך Google</span>
        </div>
        <div style={styles.userAddGrid} className="user-add-grid">
          <Field label="אימייל">
            <input style={{ ...styles.input, ...(form.email && !(emailOk && domainOk) ? styles.inputInvalid : {}) }}
              dir="ltr" placeholder={"name@" + ALLOWED_DOMAIN} value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })} />
            {form.email && !emailOk && <div style={styles.fieldError}>כתובת אימייל לא תקינה</div>}
            {form.email && emailOk && !domainOk && <div style={styles.fieldError}>הגישה מוגבלת לדומיין {ALLOWED_DOMAIN}</div>}
            {exists && <div style={styles.fieldError}>המשתמש כבר קיים ברשימה</div>}
          </Field>
          <Field label="שם לתצוגה">
            <input style={styles.input} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
          <Field label="תפקיד">
            <select style={styles.input} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ROLES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
            </select>
          </Field>
        </div>
        <div style={styles.userAddFoot}>
          <button style={{ ...styles.addCampaignBtn, opacity: (emailOk && domainOk && !exists && !saving) ? 1 : 0.5,
              cursor: (emailOk && domainOk && !exists && !saving) ? "pointer" : "not-allowed" }}
            disabled={!(emailOk && domainOk) || exists || saving} onClick={addUser}>
            {saving ? "שומר…" : "הוסף משתמש"}
          </button>
          <span style={styles.costHint}>{(ROLES.find((r) => r.id === form.role) || {}).hint}</span>
        </div>
      </div>

      <div style={{ ...styles.card, marginTop: 24 }}>
        <div style={styles.cardHead}><h3 style={styles.cardTitle}>הצוות</h3></div>
        {state === "loading" && <div style={styles.centerState}><RefreshCw size={26} className="spin" color={KAPPA.teal} /></div>}
        {rows.length === 0 && state !== "loading" && (
          <div style={{ padding: "16px 4px", color: KAPPA.sub, fontSize: 14 }}>עדיין אין משתמשים מוגדרים.</div>
        )}
        {rows.length > 0 && (
          <div style={{ overflowX: "auto" }}>
            <table style={styles.statTable}>
              <thead>
                <tr>
                  <th style={styles.th}>משתמש</th>
                  <th style={styles.thCenter}>תפקיד</th>
                  <th style={styles.thCenter}>לידים</th>
                  <th style={styles.thCenter}>משימות פתוחות</th>
                  <th style={styles.thCenter}>גישה</th>
                  <th style={styles.thCenter}>פעולות</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((u) => {
                  const stat = load[u.email] || { leads: 0, tasks: 0 };
                  const isMe = me && me.email === u.email;
                  const lastAdmin = u.role === "admin" && u.active &&
                    rows.filter((x) => x.role === "admin" && x.active).length <= 1;
                  return (
                    <tr key={u.email}>
                      <td style={styles.tdName}>
                        {editEmail === u.email ? (
                          <input
                            style={{ ...styles.input, maxWidth: 200 }}
                            value={nameDraft}
                            autoFocus
                            disabled={busy === u.email}
                            onChange={(e) => setNameDraft(e.target.value)}
                            onBlur={() => commitName(u)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") commitName(u);
                              if (e.key === "Escape") setEditEmail("");
                            }}
                            aria-label={`שם עבור ${u.email}`}
                          />
                        ) : (
                          <button className="row-btn" style={styles.campName}
                            disabled={!isAdmin}
                            title={isAdmin ? "לחץ כדי לשנות את השם" : ""}
                            onClick={() => { setNameDraft(u.name || ""); setEditEmail(u.email); }}>
                            {u.name || u.email}
                          </button>
                        )}
                        <div style={styles.campMeta} dir="ltr">{u.email}{isMe ? " · אתה" : ""}</div>
                      </td>
                      <td style={styles.tdCenter}>
                        <select style={{ ...styles.input, maxWidth: 130 }} value={u.role}
                          disabled={busy === u.email || lastAdmin}
                          title={lastAdmin ? "זה המנהל האחרון. הוסיפו מנהל נוסף לפני שינוי" : ""}
                          onChange={(e) => patch(u, { role: e.target.value })}
                          aria-label={`תפקיד עבור ${u.email}`}>
                          {ROLES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
                        </select>
                      </td>
                      <td style={styles.tdCenter}>{stat.leads}</td>
                      <td style={styles.tdCenter}>{stat.tasks}</td>
                      <td style={styles.tdCenter}>
                        <span style={{ ...styles.statusPill,
                          background: u.active ? "#ECFDF5" : "#FEF2F2",
                          color: u.active ? "#047857" : "#B91C1C" }}>
                          <span style={{ ...styles.statusDot, background: u.active ? "#10B981" : "#EF4444" }} />
                          {u.active ? "פעיל" : "מושבת"}
                        </span>
                      </td>
                      <td style={styles.tdCenter}>
                        <div style={styles.rowActions}>
                          <button
                            style={{ ...styles.campToggleBtn, opacity: (busy === u.email || lastAdmin) ? 0.5 : 1,
                              background: u.active ? "#F1F5F9" : KAPPA.tealSoft,
                              color: u.active ? KAPPA.sub : KAPPA.tealDark,
                              borderColor: u.active ? "#E2E8F0" : `${KAPPA.teal}55`,
                              cursor: (busy === u.email || lastAdmin) ? "not-allowed" : "pointer" }}
                            disabled={busy === u.email || lastAdmin}
                            title={lastAdmin ? "אי אפשר להשבית את המנהל האחרון" : (stat.leads ? `רשומים עליו ${countOf(stat.leads, "ליד אחד", "לידים")}. כדאי להעביר קודם` : "")}
                            onClick={() => patch(u, { active: !u.active })}>
                            <Power size={14} /> {busy === u.email ? "…" : (u.active ? "השבת" : "הפעל")}
                          </button>
                          <button
                            style={{ ...styles.campToggleBtn,
                              opacity: (busy === u.email || lastAdmin || isMe) ? 0.5 : 1,
                              background: confirmDel === u.email ? "#B91C1C" : "#FEF2F2",
                              color: confirmDel === u.email ? "#fff" : "#B91C1C",
                              borderColor: confirmDel === u.email ? "#B91C1C" : "#FECACA",
                              cursor: (busy === u.email || lastAdmin || isMe) ? "not-allowed" : "pointer" }}
                            disabled={busy === u.email || lastAdmin || isMe}
                            title={isMe ? "אי אפשר למחוק את עצמך" : (lastAdmin ? "אי אפשר למחוק את המנהל האחרון" : (stat.leads ? `רשומים עליו ${countOf(stat.leads, "ליד אחד", "לידים")}. כדאי להעביר קודם` : ""))}
                            onClick={() => removeRow(u)}
                            onBlur={() => setConfirmDel((v) => (v === u.email ? "" : v))}>
                            <Trash2 size={14} /> {confirmDel === u.email ? "בטוח? לחץ שוב" : "מחק"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <p style={styles.costHint}>
          משתמש מושבת לא יכול להיכנס, ולא מוצע כאחראי על לידים. הלידים והמשימות שכבר רשומים
          עליו נשארים, וכדאי להעביר אותם קודם למי שימשיך לטפל. מחיקה מסירה את המשתמש לגמרי.
          כתובת המייל היא המזהה, ולהחלפתה צריך למחוק ולהוסיף מחדש. אילו התראות כל אחד מקבל
          נקבע במסך ההתראות, בלשונית "הרשאות צוות".
          <br />
          {ROLES.map((r) => `${r.label}: ${r.hint}`).join(" · ")}
        </p>
        {!isAdmin && <p style={styles.costHint}>אין לך הרשאת מנהל — התצוגה לקריאה בלבד.</p>}
      </div>
    </div>
  );
}

// ============ Tasks ============
// Every open task across every lead, in one list. This is the screen a sales
// person lives in: what is due today, what slipped, and whose it is.
// The "done" control for a task: a real, framed checkbox with its action
// written next to it, so it reads as something to click rather than a status
// icon. Done → filled green with "בוצע"; hovering a done task offers the undo.
function TaskCheck({ done, onToggle, compact }) {
  const { canEdit } = useUsers();
  return (
    <button
      type="button" className={`task-check${done ? " is-done" : ""}`}
      style={{ ...styles.taskCheckBtn, ...(compact ? styles.taskCheckBtnCompact : {}), ...(done ? styles.taskCheckBtnDone : {}), cursor: canEdit ? "pointer" : "not-allowed" }}
      onClick={() => canEdit && onToggle()} disabled={!canEdit}
      role="checkbox" aria-checked={done} aria-label={done ? "בוצע" : "סמן כבוצע"}
      title={done ? "לחץ כדי להחזיר את המשימה לפתוחה" : "לחץ כדי לסמן שהמשימה בוצעה"}>
      <span className="task-check-box" style={{ ...styles.taskCheckBox, ...(done ? styles.taskCheckBoxDone : {}) }}>
        {done && <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12" /></svg>}
      </span>
      {!compact && (
        <span className="task-check-label" style={{ ...styles.taskCheckLabel, color: done ? "#047857" : KAPPA.graphite }}>
          {done ? "בוצע" : "סמן כבוצע"}
        </span>
      )}
    </button>
  );
}

// Every open task across every lead: what slipped, what's for today, what's next.
function TasksBoard({ leads, session, work, flash, isMobile }) {
  const { scope, pick, who } = useScope(leads, session);
  const { label: typeLabel } = useTaskTypes();
  const { rows: userRows, canEdit } = useUsers();
  const [showDone, setShowDone] = useState(false);
  const items = useMemo(() => workItems(leads, who), [leads, who]);
  const done = useMemo(() => (!showDone ? [] : leads.flatMap((lead) => parseTasks(lead).filter((t) => t.done && (!who || String(t.owner || lead.owner || "").toLowerCase() === who)).map((task) => ({ lead, task })))
    .sort((a, b) => (parseDMY(b.task.done_at || b.task.due) || 0) - (parseDMY(a.task.done_at || a.task.due) || 0))), [leads, who, showDone]);
  const today = startOfToday(), showOwner = scope === "all";
  const late = items.filter((x) => x.due && x.due < today), now = items.filter((x) => x.due && x.due.getTime() === today.getTime());
  const next = items.filter((x) => x.due && x.due > today), undated = items.filter((x) => !x.due);
  return (
    <div>
      <div style={styles.pageHeadRow}>
        <div>
          <h1 style={styles.pageTitle}>משימות</h1>
          <p style={{ ...styles.pageSub, marginBottom: 0 }}>{items.length === 0 ? "אין משימות פתוחות" : [countOf(items.length, "משימה פתוחה אחת", "משימות פתוחות"), late.length > 0 && `${late.length} באיחור`, now.length > 0 && `${now.length} להיום`].filter(Boolean).join(" · ")}</p>
        </div>
        <ScopeToggle scope={scope} pick={pick} />
      </div>
      {items.length === 0 && (
        <div style={styles.centerState}><CheckCircle2 size={38} color="#94A3B8" /><p style={styles.stateText}>הכול סגור. משימה חדשה מוסיפים מתוך כרטיס הליד.</p></div>
      )}
      <WorkList title="באיחור" tone="#B42318" items={late} work={work} showOwner={showOwner} limit={20} />
      <WorkList title="היום" items={now} work={work} showOwner={showOwner} limit={20} />
      <WorkList title="בהמשך" items={next} work={work} showOwner={showOwner} limit={20} />
      <WorkList title="בלי תאריך" items={undated} work={work} showOwner={showOwner} limit={20} />
      <label style={styles.taskShowDone}><input type="checkbox" checked={showDone} onChange={(e) => setShowDone(e.target.checked)} /> להציג גם משימות שבוצעו</label>
      {showDone && (
        <div style={{ ...styles.taskList, marginTop: 12 }}>
          {done.length === 0 && <div style={styles.workEmpty}>עוד לא סומנו משימות כבוצעו.</div>}
          {done.slice(0, 50).map(({ lead, task }) => (
            <div key={lead.id + task.id} style={styles.taskRow}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <button className="work-name" style={{ ...styles.workName, fontSize: 16 }} onClick={() => work.onOpen(lead)}>{lead.name}</button>
                <div style={styles.workMeta}>{joinBits([task.title || typeLabel(task.type), task.done_at && `בוצע ב-${task.done_at}`, showOwner && task.owner && ownerLabel(task.owner, userRows)])}</div>
              </div>
              {canEdit && <button style={styles.quietLink} onClick={() => work.onToggle(lead, task.id)}>להחזיר לפתוחות</button>}
            </div>
          ))}
        </div>
      )}
      <TaskTypesManager flash={flash} isMobile={isMobile} />
    </div>
  );
}

// Editing the list of task types available in every lead's task form.
// Renaming keeps the type's id, so tasks already recorded against it follow the
// new name instead of losing their type. The call type and the names the system
// itself uses can't be deleted or taken.
const SYSTEM_TYPE_NAMES = ["אחר", "דמי הפניה", "תשלום דמי הפניה"];
function TaskTypesManager({ flash }) {
  const { rows, state, save, remove, reload } = useTaskTypes();
  const { isAdmin } = useUsers();
  const [open, setOpen] = useState(false);
  const [newLabel, setNewLabel] = useState("");
  const [busy, setBusy] = useState("");
  const [editId, setEditId] = useState("");
  const [draft, setDraft] = useState("");
  const [confirmDel, setConfirmDel] = useState("");
  if (!isAdmin) return null;
  const taken = (label, exceptId) => {
    if (SYSTEM_TYPE_NAMES.includes(label)) { flash("השם הזה שמור למערכת", "err"); return true; }
    if (rows.some((t) => t.label === label && t.type_id !== exceptId)) { flash("סוג משימה בשם הזה כבר קיים", "err"); return true; }
    return false;
  };
  const addType = async () => {
    const label = newLabel.trim();
    if (!label || taken(label)) return;
    setBusy("add");
    const ok = await save({ label, active: true, sort: (rows.length + 1) * 10 });
    setBusy("");
    if (ok) { setNewLabel(""); flash("סוג המשימה נוסף"); } else flash("ההוספה נכשלה", "err");
  };
  const commit = async (row) => {
    const label = draft.trim();
    setEditId("");
    if (!label || label === row.label || taken(label, row.type_id)) return;
    setBusy(row.type_id);
    const ok = await save({ ...row, label });
    setBusy("");
    flash(ok ? "השם עודכן" : "העדכון נכשל", ok ? "ok" : "err");
  };
  const removeType = async (row) => {
    if (confirmDel !== row.type_id) { setConfirmDel(row.type_id); return; }
    setConfirmDel("");
    setBusy(row.type_id);
    const ok = await remove(row.type_id);
    setBusy("");
    flash(ok ? "סוג המשימה נמחק" : "המחיקה נכשלה", ok ? "ok" : "err");
  };
  return (
    <div style={{ ...styles.card, marginTop: 28 }}>
      <button type="button" style={{ ...styles.foldHead, padding: "16px 22px" }} aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span style={styles.foldTitle}>סוגי משימות</span>
        <span style={styles.foldSummary}>{rows.map((t) => t.label).join(", ")}</span>
        <ChevronDown size={18} color={KAPPA.sub} style={{ marginInlineStart: "auto", flexShrink: 0, transform: open ? "rotate(180deg)" : "none" }} />
      </button>
      {open && (
        <div style={{ padding: "0 0 16px" }}>
          <div style={styles.addCampaignRow}>
            <input style={styles.addCampaignInput} placeholder="סוג משימה חדש" aria-label="סוג משימה חדש" value={newLabel} onChange={(e) => setNewLabel(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") addType(); }} />
            <button style={{ ...styles.addCampaignBtn, opacity: busy === "add" || !newLabel.trim() ? 0.5 : 1 }} disabled={busy === "add" || !newLabel.trim()} onClick={addType}>{busy === "add" ? "מוסיף…" : "הוסף"}</button>
          </div>
          {state === "error" && (
            <div style={styles.centerState}>
              <AlertCircle size={30} color="#B91C1C" />
              <p style={styles.stateText}>לא הצלחנו לטעון את סוגי המשימות.</p>
              <button style={styles.retryBtn} onClick={reload}>נסה שוב</button>
            </div>
          )}
          {rows.map((t) => (
            <div key={t.type_id} style={styles.typeRow}>
              {editId === t.type_id ? (
                <input style={{ ...styles.input, maxWidth: 220 }} value={draft} autoFocus aria-label={`שם חדש ל${t.label}`} onChange={(e) => setDraft(e.target.value)} onBlur={() => commit(t)}
                  onKeyDown={(e) => { if (e.key === "Enter") e.currentTarget.blur(); if (e.key === "Escape") { e.stopPropagation(); setEditId(""); } }} />
              ) : (
                <button className="row-btn" style={{ ...styles.campName, flex: 1, textAlign: "right" }} title="לחץ כדי לשנות את השם" onClick={() => { setDraft(t.label); setEditId(t.type_id); }}>{t.label}</button>
              )}
              {t.type_id === CALL_TYPE
                ? <span style={styles.lockedNote}><Lock size={14} /> המערכת נשענת עליו</span>
                : (
                  <button style={{ ...styles.campToggleBtn, opacity: busy === t.type_id ? 0.5 : 1, background: confirmDel === t.type_id ? "#B91C1C" : "#FEF2F2", color: confirmDel === t.type_id ? "#fff" : "#B91C1C", borderColor: confirmDel === t.type_id ? "#B91C1C" : "#FECACA" }}
                    disabled={busy === t.type_id} onClick={() => removeType(t)} onBlur={() => setConfirmDel((v) => (v === t.type_id ? "" : v))}>
                    <Trash2 size={14} /> {confirmDel === t.type_id ? "בטוח? לחץ שוב" : "מחק"}
                  </button>
                )}
            </div>
          ))}
          <p style={styles.costHint}>אלה הסוגים שמוצעים בכרטיס הליד, ולצידם תמיד "אחר" להקלדה חופשית. מחיקת סוג לא משנה משימות שכבר נוצרו.</p>
        </div>
      )}
    </div>
  );
}

// Tasks for a single lead, inside the drawer. Open ones first; done ones fold.
function TasksBlock({ lead, owners, session, canEdit, onChangeTasks, onFee, onDirty }) {
  const tasks = parseTasks(lead);
  const { active: taskTypes, label: typeLabel } = useTaskTypes();
  const { rows: userRows } = useUsers();
  const [adding, setAdding] = useState(false);
  const [showDone, setShowDone] = useState(false);
  const [type, setType] = useState("");
  const [customTitle, setCustomTitle] = useState("");
  const [due, setDue] = useState("");
  const defaultOwner = lead.owner || (owners.includes(DEFAULT_TASK_OWNER) ? DEFAULT_TASK_OWNER : ((session && session.email) || ""));
  const [owner, setOwner] = useState(defaultOwner);
  const [saving, setSaving] = useState(false);
  const typeId = type || (taskTypes[0] && taskTypes[0].type_id) || OTHER_TASK;
  const isOther = typeId === OTHER_TASK;
  // The chosen type is the task's name; "אחר" swaps in whatever was typed.
  const title = isOther ? customTitle.trim() : (typeLabel(typeId) || "");
  useEffect(() => { if (onDirty) onDirty(adding && (customTitle.trim() !== "" || due !== "")); }, [adding, customTitle, due]); // eslint-disable-line react-hooks/exhaustive-deps
  const add = async () => {
    if (!title || saving) return;
    setSaving(true);
    const task = { id: newTaskId(), title, type: typeId, due, owner, done: false, created_at: todayStr() };
    const ok = await onChangeTasks(lead.id, (ts) => [...ts, task], { tell: [task], message: "המשימה נוספה" });
    setSaving(false);
    if (ok) { setCustomTitle(""); setDue(""); setAdding(false); }
  };
  const patchTask = (t, patch) => onChangeTasks(lead.id, (ts) => ts.map((x) => (x.id === t.id ? { ...x, ...patch } : x)),
    patch.owner && patch.owner !== t.owner ? { tell: [{ ...t, ...patch }] } : undefined);
  const byDue = (a, b) => (parseDMY(a.due) || Infinity) - (parseDMY(b.due) || Infinity);
  const open = tasks.filter((t) => !t.done).sort(byDue), done = tasks.filter((t) => t.done);
  const toggle = (t) => patchTask(t, { done: !t.done, done_at: !t.done ? todayStr() : "" });
  return (
    <div style={styles.block}>
      <div style={styles.blockHead}>
        <h3 style={{ ...styles.blockTitle, margin: 0 }}>משימות</h3>
        {canEdit && !adding && <button style={styles.linkBtn} onClick={() => { setOwner(defaultOwner); setAdding(true); }}><Plus size={16} /> הוסף משימה</button>}
      </div>
      {open.length === 0 && !adding && <div style={styles.histEmpty}>אין משימות פתוחות.</div>}
      {open.map((t) => {
        const d = parseDMY(t.due), late = !!d && d < startOfToday(), system = t.type === REFERRAL_FEE_TYPE;
        return (
          <div key={t.id} style={styles.taskMini}>
            {t.ask ? <span style={{ ...styles.taskCheckBox, borderStyle: "dashed" }} /> : <TaskCheck done={false} onToggle={() => toggle(t)} compact />}
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={styles.taskMiniTitle}>
                {canEdit && !system ? <InlineText value={t.title} placeholder="שם המשימה" onCommit={(v) => { if (v && v !== t.title) patchTask(t, { title: v }); }} /> : t.title}
              </div>
              <div style={styles.taskMiniEditRow}>
                {canEdit ? <InlineDate value={t.due || ""} placeholder="בלי תאריך" onCommit={(v) => { if (v !== (t.due || "")) patchTask(t, { due: v }); }} /> : <span>{t.due || "בלי תאריך"}</span>}
                {late && <span style={styles.taskLate}>באיחור</span>}
                {canEdit ? (
                  <span className="inline-date" style={{ ...styles.inlineSelectWrap, margin: 0, maxWidth: 190 }} title="לחץ לשינוי האחראי. נשמר מיד">
                    <select style={{ ...styles.inlineSelect, fontSize: 14, fontWeight: 600, color: KAPPA.sub }} value={t.owner || ""} aria-label="אחראי"
                      onChange={(e) => { if (e.target.value !== (t.owner || "")) patchTask(t, { owner: e.target.value }); }}>
                      <option value="">בלי אחראי</option>
                      {(t.owner && !owners.includes(t.owner) ? owners.concat([t.owner]) : owners).map((o) => <option key={o} value={o}>{ownerLabel(o, userRows)}</option>)}
                    </select>
                  </span>
                ) : (t.owner && <span>{ownerLabel(t.owner, userRows)}</span>)}
              </div>
              {t.ask && canEdit && (
                <div style={{ ...styles.feeRow, marginTop: 8 }}>
                  <button type="button" style={{ ...styles.feeBtn, ...styles.feeBtnOn }} onClick={() => onFee(lead, FEE_YES)}>כן, מגיעים</button>
                  <button type="button" style={styles.feeBtn} onClick={() => onFee(lead, FEE_NO)}>לא מגיעים</button>
                </div>
              )}
            </div>
            {canEdit && !system && <button style={styles.taskDelete} onClick={() => onChangeTasks(lead.id, (ts) => ts.filter((x) => x.id !== t.id), { message: "המשימה נמחקה" })} aria-label="מחק משימה" title="מחק">×</button>}
          </div>
        );
      })}
      {adding && (
        <div style={styles.addTaskBox}>
          <div style={styles.fieldRow}>
            <Field label="מה לעשות">
              <select style={styles.input} value={typeId} onChange={(e) => setType(e.target.value)}>
                {taskTypes.map((t) => <option key={t.type_id} value={t.type_id}>{t.label}</option>)}
                <option value={OTHER_TASK}>אחר…</option>
              </select>
            </Field>
            <DateField label="עד מתי" value={due} onChange={setDue} />
          </div>
          {isOther && <Field label="שם המשימה"><input style={styles.input} value={customTitle} autoFocus onChange={(e) => setCustomTitle(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") add(); }} /></Field>}
          <Field label="אחראי">
            <select style={styles.input} value={owner} onChange={(e) => setOwner(e.target.value)}>
              {(owner && !owners.includes(owner) ? owners.concat([owner]) : owners).map((o) => <option key={o} value={o}>{ownerLabel(o, userRows)}</option>)}
            </select>
          </Field>
          <div style={{ display: "flex", gap: 10 }}>
            <MainBtn style={{ flex: 1 }} disabled={!title || saving} onClick={add}>{saving ? "שומר…" : "הוסף משימה"}</MainBtn>
            <SideBtn onClick={() => { setAdding(false); setCustomTitle(""); setDue(""); }}>ביטול</SideBtn>
          </div>
        </div>
      )}
      {done.length > 0 && (
        <>
          <button style={styles.quietLink} aria-expanded={showDone} onClick={() => setShowDone((v) => !v)}>{showDone ? "להסתיר משימות שבוצעו" : countOf(done.length, "משימה אחת שבוצעה", "משימות שבוצעו")}</button>
          {showDone && done.map((t) => (
            <div key={t.id} style={styles.taskMini}>
              <TaskCheck done onToggle={() => toggle(t)} compact />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ ...styles.taskMiniTitle, color: KAPPA.sub, textDecoration: "line-through" }}>{t.title}</div>
                <div style={styles.taskMiniMeta}>{joinBits([t.done_at && `בוצע ב-${t.done_at}`, t.owner && ownerLabel(t.owner, userRows)])}</div>
              </div>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

// ============ Journey ============
// Who is on their way in, whose move it is, for how long, and the one button
// that takes them to the next step.
function JourneyBoard({ leads, onOpen, onStart, onSend, onAgain, onFinish, canEdit }) {
  const rows = leads.map((lead) => {
    const j = journeyState(lead);
    const since = parseDMY(lead.journey_updated_at) || (j.sent ? null : parseDMY(lead.stage_since));
    return { lead, j, days: since ? Math.max(0, dayDiff(startOfToday(), since)) : null };
  }).sort((a, b) => (a.j.state === "theirs") - (b.j.state === "theirs") || (b.days || 0) - (a.days || 0));
  const ours = rows.filter((r) => r.j.state !== "theirs").length;
  return (
    <div>
      <h1 style={styles.pageTitle}>ליווי משקיעים</h1>
      <p style={styles.pageSub}>
        {rows.length === 0 ? `מי שעובר ל"${stageOf("interested").label}" מופיע כאן, עד שהוא מסיים את הקליטה`
          : <>{countOf(rows.length, "משקיע אחד בליווי", "משקיעים בליווי")}{ours > 0 ? <> · <strong style={{ color: "#B45309" }}>{countOf(ours, "אחד מחכה לכם", "מחכים לכם")}</strong></> : " · כולם אצל המשקיעים"}</>}
      </p>
      {rows.length === 0 && (
        <div style={styles.centerState}><Target size={40} color="#94A3B8" /><p style={styles.stateText}>אין כרגע משקיעים בליווי.</p></div>
      )}
      <div style={styles.journeyList}>
        {rows.map(({ lead: l, j, days }) => {
          const mine = j.state !== "theirs", step = JOURNEY_SEND[j.next] || {};
          return (
            <div key={l.id} style={{ ...styles.journeyCard, borderRight: `4px solid ${mine ? "#F59E0B" : KAPPA.teal}` }}>
              <div style={styles.journeyHead}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <button className="work-name" style={styles.workName} onClick={() => onOpen(l)}>{l.name}</button>
                  <div style={styles.journeyMeta}>
                    {[l.track, Number(l.amount) > 0 && fmtMoney(l.amount)].filter(Boolean).map((x, i) => <React.Fragment key={i}>{i > 0 && " · "}<bdi>{x}</bdi></React.Fragment>)}
                  </div>
                </div>
                <StageChip stage={stageOf(l.stage)} />
              </div>
              <JourneyBar lead={l} />
              <div className="journey-now" style={styles.journeyNow}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={styles.journeyWait}>{j.state === "idle" ? "הליווי עוד לא התחיל" : mine ? <>התור שלכם: {step.todo}</> : <>מחכים למשקיע {JOURNEY_WAIT[j.sent]}</>}</div>
                  {days != null && <div style={styles.journeyDays}>{days === 0 ? "מהיום" : days === 1 ? "מאתמול" : `כבר ${daysText(days)}`}</div>}
                </div>
                {canEdit && (
                  <div className="journey-btns" style={styles.journeyBtns}>
                    {j.state === "idle" ? <MainBtn style={styles.journeyBtn} onClick={() => onStart(l)}>{step.button}</MainBtn>
                      : mine ? <MainBtn style={styles.journeyBtn} onClick={() => onSend(l, j.next)}>{step.button}</MainBtn>
                      : <SideBtn style={styles.journeyBtn} onClick={() => onSend(l, j.next)}>{step.button}</SideBtn>}
                    {!mine && <button style={styles.quietLink} onClick={() => onAgain(l, j.sent)}>לשלוח שוב את המייל</button>}
                    {j.state !== "idle" && <button style={styles.quietLink} onClick={() => onFinish(l)}>הליווי הסתיים</button>}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
// The steps. Done ones are filled, the current one has a ring. On a narrow
// card only the current step is named, so nothing has to be tiny.
function JourneyBar({ lead, narrow }) {
  const isMobile = useIsMobile();
  const { sent, done } = journeyState(lead);
  const small = narrow || isMobile;
  const at = Math.min(JOURNEY_LAST, Math.max(1, done >= sent ? stepAfter(done) : sent));
  const where = `שלב ${stepNo(at)} מתוך ${JOURNEY_WAY.length}`;
  return (
    <div>
      <div style={styles.journeyBar} role="img" aria-label={`${where}: ${JOURNEY[at - 1]}`}>
        {JOURNEY_WAY.map(({ n, label }, i) => {
          const isDone = n <= done, isNow = n === at && !isDone;
          return (
            <React.Fragment key={n}>
              <div style={{ ...styles.jStep, ...(small ? { width: "auto" } : {}) }}>
                <div style={{
                  ...styles.jDot, ...(small ? styles.jDotSmall : {}),
                  background: isDone ? KAPPA.action : "#fff",
                  borderColor: (isDone || isNow) ? KAPPA.action : "#CBD5E1", borderWidth: isNow ? 3 : 2,
                  color: isDone ? "#fff" : isNow ? KAPPA.action : KAPPA.sub,
                  boxShadow: isNow ? `0 0 0 4px ${KAPPA.teal}22` : "none",
                }}>{isDone ? <CheckCircle2 size={small ? 13 : 16} /> : i + 1}</div>
                {!small && <span style={{ ...styles.jLabel, color: (isDone || isNow) ? KAPPA.ink : KAPPA.sub, fontWeight: isNow ? 700 : 500 }}>{label}</span>}
              </div>
              {i < JOURNEY_WAY.length - 1 && <div style={{ ...styles.jLine, ...(small ? { marginTop: 13 } : {}), background: isDone ? KAPPA.action : "#E2E8F0" }} />}
            </React.Fragment>
          );
        })}
      </div>
      {small && <div style={styles.jNow}>{where}: <strong>{JOURNEY[at - 1]}</strong></div>}
    </div>
  );
}

// ============ Investments Editor ============
// The investment mix: the investor's total, and for every track how much of it
// goes there, in percent and in dollars. Typing either one updates the other;
// changing the total keeps the percentages. Eligible tracks with money in them
// get a compound-interest toggle.
// A number box that keeps what's being typed while it has focus, and shows the
// tidy value otherwise (so "33.3" or "100K" isn't rewritten mid-typing).
function MixNumberInput({ value, display, parse, onValue, style, ...rest }) {
  const [text, setText] = useState(null);
  const shown = text != null ? text : display(value);
  return (
    <input {...rest} style={style} value={shown} dir="ltr" inputMode="decimal"
      onFocus={(e) => { setText(shown); e.target.select(); }}
      onBlur={() => setText(null)}
      onChange={(e) => {
        const t = e.target.value;
        setText(t);
        const n = parse(t);
        if (!isNaN(n)) onValue(n);
      }} />
  );
}
const mixMoneyShown = (v) => (Number(v) ? Number(v).toLocaleString("en-US") : "");
const mixPctShown = (p) => (p > 0 ? String(roundPct(p)) : "");
const mixParsePct = (t) => {
  const s = String(t || "").replace(/[%\s]/g, "");
  if (!s) return 0;
  return /^\d*\.?\d*$/.test(s) ? Math.min(100, Number(s) || 0) : NaN;
};
function InvestmentsEditor({ value, onChange, bare }) {
  const alloc = value;
  const st = allocationStatus(alloc);
  const typedTotal = Number(alloc.total) || 0;
  const barBase = Math.max(st.total, st.allocated) || 1;
  const statusColor = st.state === "ok" ? "#047857" : st.state === "over" ? "#B42318" : st.state === "under" ? "#B45309" : KAPPA.sub;
  let statusText = "";
  if (st.state === "ok") statusText = `מחולק במלואו: ${fmtMoney(st.allocated)} · 100%`;
  else if (st.state === "under") statusText = st.allocated
    ? `עוד לא שויכו ${fmtMoney(st.diff)} (${fmtPct(pctOf(st.diff, st.total))}) מתוך ${fmtMoney(st.total)}`
    : `עוד לא נבחרו מסלולים ל-${fmtMoney(st.total)}`;
  else if (st.state === "over") statusText = `המסלולים גבוהים מסכום ההשקעה ב-${fmtMoney(-st.diff)} (${fmtPct(pctOf(st.allocated, st.total))}). יש להוריד מהמסלולים או להגדיל את הסכום`;
  return (
    <div style={styles.invWrap}>
      {!bare && <div style={styles.invHead}><span style={{ ...styles.fieldLabel, marginBottom: 0 }}>תמהיל השקעה</span></div>}
      <div style={styles.mixTotalRow}>
        <span style={styles.mixTotalLabel}>סכום השקעה</span>
        <MixNumberInput data-alloc-total="1" style={{ ...styles.input, ...styles.mixTotalInput }}
          placeholder={st.allocated ? mixMoneyShown(st.allocated) : "$"}
          value={alloc.total} display={mixMoneyShown} parse={parseMoneyInput}
          onValue={(n) => onChange(setAllocationTotal(alloc, n))} aria-label="סכום השקעה" />
      </div>
      <div style={styles.mixBar} aria-hidden="true">
        {alloc.rows.map((r) => (Number(r.amount) || 0) > 0 && (
          <div key={r.track} title={`${r.track} ${fmtPct(pctOf(r.amount, st.total))}`}
            style={{ width: `${((Number(r.amount) || 0) / barBase) * 100}%`, background: trackColor(r.track) }} />
        ))}
      </div>
      {alloc.rows.map((r, i) => {
        const amt = Number(r.amount) || 0;
        const pct = pctOf(amt, st.total);
        const eligible = isCompoundEligible(r.track);
        return (
          <div key={r.track} style={styles.invRow}>
            <div style={styles.invRowTop}>
              <span style={styles.mixTrackName}>
                <span style={{ ...styles.mixDot, background: trackColor(r.track) }} />{r.track}
              </span>
              <span style={styles.mixField}>
                <MixNumberInput style={{ ...styles.input, ...styles.mixPctInput }} placeholder="0"
                  value={pct} display={mixPctShown} parse={mixParsePct}
                  disabled={typedTotal <= 0}
                  title={typedTotal <= 0 ? "הזן סכום השקעה כדי לחלק באחוזים" : ""}
                  onValue={(p) => onChange(setAllocationPct(alloc, i, p))} aria-label={`אחוז ל-${r.track}`} />
                <span style={styles.mixUnit}>%</span>
              </span>
              <span style={styles.mixField}>
                <span style={styles.mixUnit}>$</span>
                <MixNumberInput data-alloc-amount="1" style={{ ...styles.input, ...styles.mixMoneyInput }} placeholder="0"
                  value={r.amount} display={mixMoneyShown} parse={parseMoneyInput}
                  onValue={(n) => onChange(setAllocationRow(alloc, i, { amount: n || "" }))} aria-label={`סכום ל-${r.track}`} />
              </span>
            </div>
            {(st.state === "under" && st.allocated > 0 && typedTotal > 0) || (eligible && amt > 0) ? (
              <div style={styles.mixRowFoot}>
                {eligible && amt > 0 && (
                  <label style={{ ...styles.invCompound, marginTop: 0 }}>
                    <input type="checkbox" checked={!!r.compound} onChange={(e) => onChange(setAllocationRow(alloc, i, { compound: e.target.checked }))} />
                    <span>מעוניין בריבית דריבית</span>
                  </label>
                )}
                {st.state === "under" && st.allocated > 0 && typedTotal > 0 && (
                  <button type="button" style={styles.mixFillBtn} onClick={() => onChange(fillAllocationRemainder(alloc, i))}>
                    + היתרה ({fmtMoney(st.diff)})
                  </button>
                )}
              </div>
            ) : null}
          </div>
        );
      })}
      {statusText && <div style={{ ...styles.mixStatus, color: statusColor }}>{statusText}</div>}
      {typedTotal <= 0 && st.allocated === 0 && (
        <div style={styles.mixHint}>הזן סכום השקעה כדי לחלק אותו באחוזים, או הקלד סכום ליד כל מסלול.</div>
      )}
    </div>
  );
}

// Investment mix, edited in place in the lead card. Changes are held until
// "שמור תמהיל" because a mix is usually typed across several fields; the
// drawer asks before closing while there are unsaved changes.
function InvestmentsInline({ lead, onSave, onDirty }) {
  const saved = allocationFromLead(lead);
  const savedKey = JSON.stringify(saved);
  const [alloc, setAlloc] = useState(saved);
  // The stored mix the editor was last loaded from; "dirty" means the user
  // changed something since, not that the stored value moved underneath.
  const [baseKey, setBaseKey] = useState(savedKey);
  const [saving, setSaving] = useState(false);
  const dirty = JSON.stringify(alloc) !== baseKey;
  // Pick up a change saved elsewhere ("גובה השקעה", another user, the 30-second
  // refresh) — but never while the user is in the middle of editing.
  useEffect(() => {
    if (savedKey === baseKey) return;
    if (!dirty) setAlloc(JSON.parse(savedKey));
    if (!dirty) setBaseKey(savedKey);
  }, [savedKey]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (onDirty) onDirty(dirty); }, [dirty]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => () => { if (onDirty) onDirty(false); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const payload = allocationPayload(alloc);
  const save = async () => {
    if (saving || !payload) return;
    setSaving(true);
    // A failed save leaves the split as typed, still marked as unsaved.
    if (await onSave(lead.id, payload)) {
      const after = allocationFromLead({ ...lead, ...payload });
      setAlloc(after);
      setBaseKey(JSON.stringify(after));
    }
    setSaving(false);
  };
  return (
    <div id={`lead-tracks-${lead.id}`}>
      <InvestmentsEditor value={alloc} onChange={setAlloc} bare />
      {dirty && (
        <div style={{ display: "flex", gap: 10 }}>
          <button style={{ ...styles.saveBtn, flex: 1, opacity: saving || !payload ? 0.5 : 1 }} disabled={saving || !payload} onClick={save}
            title={payload ? "" : "המסלולים גבוהים מסכום ההשקעה"}>
            {saving ? "שומר…" : "שמור תמהיל"}
          </button>
          <button style={styles.cancelBtn} disabled={saving} onClick={() => { setAlloc(JSON.parse(savedKey)); setBaseKey(savedKey); }}>ביטול</button>
        </div>
      )}
    </div>
  );
}

// Phone / email pill in the lead card. The pill still calls or opens a draft;
// the small pencil on it edits the value in place (Enter or clicking away
// saves, Esc cancels). An invalid value isn't saved and says why.
function ContactPill({ kind, value, href, external, canEdit, onCommit }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value || "");
  const [err, setErr] = useState("");
  const inputRef = useRef(null);
  const cancelled = useRef(false);
  useEffect(() => { if (editing && inputRef.current) { inputRef.current.focus(); inputRef.current.select(); } }, [editing]);
  useEffect(() => {
    if (!err) return undefined;
    const t = setTimeout(() => setErr(""), 5000);
    return () => clearTimeout(t);
  }, [err]);
  const isPhone = kind === "phone";
  const Icon = isPhone ? Phone : Mail;
  const label = isPhone ? "טלפון" : "מייל";
  const cell = isPhone ? {} : { flex: "1 1 200px" }; // an address needs the room
  const problemOf = (v) => {
    if (!v) return "";
    if (isPhone) return normPhone(v).length >= 9 ? "" : "מספר הטלפון לא תקין, לא נשמר";
    return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v) ? "" : "כתובת המייל לא תקינה, לא נשמרה";
  };
  const open = () => { setDraft(value || ""); setErr(""); setEditing(true); };

  if (editing) {
    return (
      <div style={styles.contactCell}>
        <input ref={inputRef} dir="ltr" type={isPhone ? "tel" : "email"} placeholder={label}
          style={styles.contactInput} value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") { e.preventDefault(); e.currentTarget.blur(); }
            if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); cancelled.current = true; e.currentTarget.blur(); }
          }}
          onBlur={() => {
            setEditing(false);
            if (cancelled.current) { cancelled.current = false; return; }
            const v = draft.trim();
            const problem = problemOf(v);
            if (problem) { setErr(problem); return; }
            if (v !== String(value || "").trim()) onCommit(v);
          }} />
      </div>
    );
  }
  if (!value) {
    if (!canEdit) return null;
    return (
      <div style={{ ...styles.contactCell, ...cell }}>
        <button type="button" style={styles.contactAdd} onClick={open}><Icon size={16} /> הוספת {label}</button>
        {err && <div style={styles.contactErr}>{err}</div>}
      </div>
    );
  }
  return (
    <div style={{ ...styles.contactCell, ...cell }}>
      <a href={href || undefined} style={{ ...styles.contactBtn, ...(canEdit ? { paddingLeft: 36 } : {}) }}
        {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}>
        <Icon size={16} style={{ flexShrink: 0 }} /><span style={styles.ellipsis}>{value}</span>
      </a>
      {canEdit && (
        <button type="button" style={styles.contactEditBtn} onClick={open} title={`עריכת ${label}`} aria-label={`עריכת ${label}`}>
          <Pencil size={13} />
        </button>
      )}
      {err && <div style={styles.contactErr}>{err}</div>}
    </div>
  );
}

// Read-only display of a lead's investment mix: each track's amount, its share
// of the total, and payout mode.
function InvestmentsView({ lead }) {
  const rows = parseInvestments(lead).filter((r) => r.track);
  if (!rows.length) return <div style={styles.histEmpty}>עוד לא נבחרו מסלולים.</div>;
  const st = allocationStatus(allocationFromLead(lead));
  return (
    <div>
      {rows.map((r, i) => (
        <div key={i} style={styles.invViewRow}>
          <span style={styles.invViewTrack}><span style={{ ...styles.mixDot, background: trackColor(r.track) }} />{r.track}</span>
          <span style={styles.mixViewPct}>{fmtPct(pctOf(r.amount, st.total))}</span>
          <span style={styles.invViewAmount}>{fmtMoney(r.amount)}</span>
          {isCompoundEligible(r.track) && (
            <span style={{ ...styles.invViewMode, color: r.compound ? KAPPA.tealDark : KAPPA.sub }}>
              {r.compound ? "ריבית דריבית" : "משיכה"}
            </span>
          )}
        </div>
      ))}
      {st.state === "under" && (
        <div style={{ ...styles.mixStatus, color: "#B45309" }}>עוד לא שויכו {fmtMoney(st.diff)} ({fmtPct(pctOf(st.diff, st.total))}) מתוך {fmtMoney(st.total)}</div>
      )}
    </div>
  );
}

// Per-lead stage history, read from the same Events log the funnel uses: who
// moved the lead, when, and how long it sat in the previous stage.
function StageHistory({ lead }) {
  const { events: allEvents, state, ensure } = useStats();
  const { rows: userRows } = useUsers();
  useEffect(() => { ensure(); }, [ensure]);
  const events = useMemo(() => allEvents
    .filter((e) => String(e.lead_id || "") === String(lead.id))
    .map((e) => ({ ...e, at: eventTime(e) }))
    .sort((a, b) => (b.at ? b.at.getTime() : 0) - (a.at ? a.at.getTime() : 0)), [allEvents, lead.id]);
  if (state === "loading" || state === "idle") return <div style={styles.histEmpty}>טוען…</div>;
  if (state === "error") return <div style={styles.histEmpty}>לא הצלחנו לטעון את ההיסטוריה.</div>;
  const born = parseDMY(lead.created_at);
  return (
    <div>
      {events.map((e, i) => {
        const to = stageOf(e.to_stage), from = e.from_stage ? stageOf(e.from_stage) : null, prev = events[i + 1];
        const held = e.at && prev && prev.at ? Math.max(0, Math.round((e.at - prev.at) / 86400000)) : null;
        return (
          <div key={e.event_id || i} style={styles.histRow}>
            <span style={{ ...styles.histDot, background: to.color }} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={styles.histMain}>
                {from && <span style={styles.histFrom}>{from.label}</span>}
                {from && <span style={styles.histArrow}>←</span>}
                <span style={{ ...styles.histTo, color: to.text }}>{to.label}</span>
              </div>
              <div style={styles.histMeta}>
                {e.at ? `${fmtDMY(e.at)} ${String(e.at.getHours()).padStart(2, "0")}:${String(e.at.getMinutes()).padStart(2, "0")}` : (e.changed_at || "")}
                {e.changed_by ? ` · ${ownerLabel(e.changed_by, userRows)}` : ""}
                {held > 0 ? ` · אחרי ${daysText(held)}` : ""}
              </div>
            </div>
          </div>
        );
      })}
      <div style={styles.histRow}>
        <span style={{ ...styles.histDot, background: "#CBD5E1" }} />
        <div style={styles.histMeta}>{born ? `נכנס למערכת ב-${fmtDMY(born)}` : "נכנס למערכת"}{events.length === 0 ? ". מאז לא נרשם מעבר שלב" : ""}</div>
      </div>
    </div>
  );
}

// ============ Drawer ============
// A section that opens and closes. Closed, its title line still tells what's in
// it. What someone opened stays open as they go from lead to lead.
const foldMemory = {};
function Fold({ id, title, summary, children, open: start, forceOpen }) {
  const [open, setOpen] = useState(foldMemory[id] != null ? foldMemory[id] : !!start);
  const isOpen = forceOpen || open;
  return (
    <section style={styles.fold}>
      <button type="button" style={{ ...styles.foldHead, cursor: forceOpen ? "default" : "pointer" }} aria-expanded={isOpen} disabled={forceOpen}
        onClick={() => { foldMemory[id] = !open; setOpen(!open); }}>
        <span style={styles.foldTitle}>{title}</span>
        {!isOpen && summary && <span style={styles.foldSummary}>{summary}</span>}
        {!forceOpen && <ChevronDown size={18} color={KAPPA.sub} style={{ marginInlineStart: "auto", flexShrink: 0, transform: isOpen ? "rotate(180deg)" : "none", transition: "transform .15s" }} />}
      </button>
      {isOpen && <div style={styles.foldBody}>{children}</div>}
    </section>
  );
}
const joinBits = (bits) => bits.filter(Boolean).map((x, i) => <React.Fragment key={i}>{i > 0 && " · "}<bdi>{x}</bdi></React.Fragment>);

function LeadDrawer({ lead, onClose, guard, onMove, onSave, onChangeTasks, onRequestDelete, onOpenJourney, session, myName, owners = [], work, flash }) {
  const isMobile = useIsMobile();
  // viewer reads but does not write; deleting is an admin action, per ROLES.
  const { canEdit, isAdmin, rows: userRows } = useUsers();
  const [maximized, setMaximized] = useState(false);
  // Every field saves in place, so what a stray click could lose is only what
  // is still being typed: a note, a task, an investment split, a transcript.
  const [dirty, setDirty] = useState({});
  const typing = useRef({});
  const mark = useCallback((what, on) => {
    typing.current = { ...typing.current, [what]: !!on };
    setDirty((d) => (!!d[what] === !!on ? d : { ...d, [what]: !!on }));
  }, []);
  const unsaved = Object.keys(dirty).filter((k) => dirty[k]);
  const [asking, setAsking] = useState(false);
  const requestClose = () => { if (unsaved.length) setAsking(true); else onClose(); };
  useEffect(() => {
    guard.current = () => { if (!Object.values(typing.current).some(Boolean)) return true; setAsking(true); return false; };
    return () => { guard.current = null; };
  }, [guard]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") requestClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });
  const st = stageOf(lead.stage), wide = maximized && !isMobile;
  const save = (patch, opts) => onSave(lead.id, patch, opts);
  const j = journeyState(lead);
  const meeting = parseDMY(lead.meeting_date);

  const top = (
    <div style={styles.cardTop}>
      <h2 style={styles.drawerName}>
        {canEdit ? <InlineText value={lead.name} placeholder="שם הליד" inputStyle={styles.drawerNameInput}
          onCommit={(v) => { if (v && v !== lead.name) save({ name: v }); }} /> : lead.name}
      </h2>
      <div style={styles.contactRow}>
        <ContactPill kind="phone" value={lead.phone ? fmtPhone(lead.phone) : ""} canEdit={canEdit} href={telLink(lead.phone)} onCommit={(v) => save({ phone: v })} />
        {waLink(lead.phone) && <div style={styles.contactCell}><a href={waLink(lead.phone)} target="_blank" rel="noopener noreferrer" style={styles.contactBtn}><MessageCircle size={16} /><span dir="ltr">WhatsApp</span></a></div>}
        <ContactPill kind="email" value={lead.email || ""} canEdit={canEdit}
          href={!lead.email ? "" : isMobile ? `mailto:${lead.email}`
            : `https://mail.google.com/mail/u/${encodeURIComponent(session.email)}/?view=cm&fs=1&to=${encodeURIComponent(lead.email)}`}
          external={!isMobile} onCommit={(v) => save({ email: v })} />
      </div>
      <div style={styles.marketingRow}>
        <MarketingEmailButton lead={lead} canEdit={canEdit} onSave={onSave} myName={myName} />
        <MarketingWhatsAppButton lead={lead} canEdit={canEdit} onSave={onSave} myName={myName} myEmail={session.email} />
      </div>
      <div style={{ marginTop: 18 }}>
        <div style={styles.detailLabel}>שלב{daysInStage(lead) != null && isInPlay(lead) ? ` · ${daysInStage(lead) === 0 ? "מהיום" : daysText(daysInStage(lead))}` : ""}</div>
        {!canEdit ? <StageChip stage={st} /> : isMobile ? (
          <span style={{ ...styles.stagePickWrap, background: st.soft, borderColor: st.color }}>
            <select style={{ ...styles.stagePick, color: st.text }} value={lead.stage} onChange={(e) => onMove(e.target.value)} aria-label="שלב">
              {STAGES.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
            </select>
            <ChevronDown size={18} color={st.text} style={styles.stagePickArrow} />
          </span>
        ) : (
          <div style={styles.switchBtns}>
            {STAGES.map((s) => {
              const on = lead.stage === s.id;
              return <button key={s.id} onClick={() => onMove(s.id)} aria-pressed={on} style={{ ...styles.switchBtn, background: on ? s.text : s.soft, color: on ? "#fff" : s.text }}>
                <span>{s.label.split(" ").map((w, i) => <React.Fragment key={i}>{i > 0 && " "}<span style={{ whiteSpace: "nowrap" }}>{w}</span></React.Fragment>)}</span>
              </button>;
            })}
          </div>
        )}
      </div>
      {isInPlay(lead) && (
        <div className="next-row" style={styles.nextRow}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={styles.detailLabel}>השיחה הבאה</div>
            <div style={{ ...styles.detailValue, display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap", color: isCallDue(lead) ? "#B42318" : KAPPA.ink }}>
              {canEdit ? <InlineDate value={lead.next_call || ""} onCommit={(v) => save({ next_call: v })} placeholder="קבע תאריך" /> : (lead.next_call || "—")}
              {parseDMY(lead.next_call) && <span style={styles.nextWhen}>{whenText(dayDiff(parseDMY(lead.next_call), startOfToday()))}</span>}
            </div>
          </div>
          {canEdit && <MainBtn onClick={() => work.onSummary(lead)}>סיכום שיחה</MainBtn>}
        </div>
      )}
      {lead.stage === "lost" && (
        <div style={{ marginTop: 14 }}>
          <div style={styles.detailLabel}>למה לא ממשיך</div>
          {canEdit ? <ReasonPicker value={lead.lost_reason} onPick={(r) => save({ lost_reason: r })} /> : <div style={styles.detailValue}>{lead.lost_reason || "לא נרשמה סיבה"}</div>}
        </div>
      )}
      {(lead.stage === "interested" || inJourney(lead)) && (
        <div style={styles.journeyPromo}>
          <div style={styles.promoHead}>
            <span>{j.state === "idle" ? "הליווי עוד לא התחיל" : j.state === "finished" ? "הליווי הסתיים" : j.state === "ours" ? `התור שלכם: ${JOURNEY_SEND[j.next].todo}` : `מחכים למשקיע ${JOURNEY_WAIT[j.sent]}`}</span>
            <button style={styles.linkBtn} onClick={onOpenJourney}>למסך הליווי <ArrowLeft size={15} /></button>
          </div>
          {j.sent > 0 && <JourneyBar lead={lead} narrow />}
        </div>
      )}
      {lead.stage === "closed" && <ReferralLink name={lead.name} flash={flash} />}
    </div>
  );
  const notes = <SummaryNotes lead={lead} onSave={onSave} canEdit={canEdit} myName={myName} onDirty={(on) => mark("notes", on)} />;
  const tasks = <TasksBlock lead={lead} owners={owners} session={session} canEdit={canEdit} onChangeTasks={onChangeTasks} onFee={work.onFee} onDirty={(on) => mark("task", on)} />;
  const details = (
    <Fold id="details" title="פרטים" forceOpen={wide} summary={joinBits([lead.owner && ownerLabel(lead.owner, userRows), lead.campaign, referrerOf(lead) && `מפנה: ${referrerOf(lead)}`, Number(lead.amount) > 0 && fmtMoney(lead.amount)])}>
      <div style={styles.detailGrid} className="detail-grid">
        <OwnerDetail lead={lead} owners={owners} canEdit={canEdit} onSave={onSave} />
        <LeadCampaignDetail lead={lead} canEdit={canEdit} onSave={onSave} />
        <ReferrerDetail lead={lead} canEdit={canEdit} onSave={onSave} onFee={work.onFee} />
        <AmountDetail lead={lead} canEdit={canEdit} onSave={onSave} />
        <DateDetail label="קשר אחרון" value={lead.last_contact || ""} canEdit={canEdit} onCommit={(v) => save({ last_contact: v })} />
        <TextDetail label="איש קשר נוסף" value={lead.contact2_name} placeholder="הוסף שם" canEdit={canEdit} onCommit={(v) => save({ contact2_name: v })}>
          {(lead.contact2_name || lead.contact2_phone) && (
            <div style={styles.detailSub}>
              {canEdit ? <InlineText value={lead.contact2_phone ? fmtPhone(lead.contact2_phone) : ""} placeholder="הוסף טלפון" onCommit={(v) => save({ contact2_phone: v })} /> : fmtPhone(lead.contact2_phone)}
              <ContactButtons phone={lead.contact2_phone} icons />
            </div>
          )}
        </TextDetail>
      </div>
    </Fold>
  );
  const meetingFold = (
    <Fold id="meeting" title="פגישה" forceOpen={wide} summary={joinBits([meeting ? `${fmtDay(meeting)}${lead.meeting_time ? ` ב-${lead.meeting_time}` : ""}` : "לא נקבעה", lead.ai_summary && "יש סיכום"])}>
      <MeetingTimes lead={lead} canEdit={canEdit} onSave={onSave} session={session} />
      <MeetingAISummary lead={lead} onSave={onSave} canEdit={canEdit} onDirty={(on) => mark("transcript", on)} />
    </Fold>
  );
  const mixRows = parseInvestments(lead).filter((r) => r.track);
  const mix = (
    <Fold id="mix" title="תמהיל השקעה" forceOpen={wide} summary={mixRows.length ? joinBits(mixRows.map((r) => r.track)) : "עוד לא נבחרו מסלולים"}>
      {canEdit ? <InvestmentsInline lead={lead} onSave={onSave} onDirty={(on) => mark("mix", on)} /> : <InvestmentsView lead={lead} />}
    </Fold>
  );
  const history = <Fold id="history" title="היסטוריית שלבים" forceOpen={wide}><StageHistory lead={lead} /></Fold>;
  const remove = isAdmin ? (
    <div style={styles.dangerZone}><button style={styles.deleteBtn} onClick={onRequestDelete}><Trash2 size={16} /> מחק ליד</button></div>
  ) : null;

  return (
    <div style={styles.overlay} onClick={requestClose}>
      <div style={{ ...styles.drawer, ...(wide ? styles.drawerMax : {}) }} className={`lead-drawer${wide ? " lead-drawer-max" : ""}`} role="dialog" aria-modal="true" aria-label={`כרטיס ליד: ${lead.name}`} onClick={(e) => e.stopPropagation()}>
        <div style={styles.drawerHead}>
          <button style={styles.iconBtn} onClick={requestClose} aria-label="סגור"><X size={20} /></button>
          {!isMobile && (
            <button style={styles.iconBtn} onClick={() => setMaximized((m) => !m)} title={maximized ? "כיווץ לתצוגה רגילה" : "הגדלה למסך מלא"} aria-label={maximized ? "כיווץ" : "הגדלה"}>
              {maximized ? <Minimize2 size={18} /> : <Maximize2 size={18} />}
            </button>
          )}
        </div>
        <div style={{ ...styles.drawerBody, ...(wide ? { padding: "24px 48px 40px" } : {}) }} className="drawer-body">
          {wide ? (
            <>
              {top}
              <div className="drawer-grid-2col">
                <div>{notes}{tasks}{meetingFold}</div>
                <div>{details}{mix}{history}{remove}</div>
              </div>
            </>
          ) : <>{top}{notes}{tasks}{details}{mix}{meetingFold}{history}{remove}</>}
        </div>
        {asking && (
          <LeavePrompt what={`יש כאן ${unsaved.map((k) => ({ notes: "הערה", task: "משימה", mix: "חלוקה למסלולים", transcript: "תמלול" }[k])).join(", ")} שעוד לא נשמרו.`}
            onStay={() => setAsking(false)} onLeave={onClose} />
        )}
      </div>
    </div>
  );
}
// The personal link a closed investor can pass on. Whoever fills in the form
// arrives with this investor already written down as the referrer.
const referLink = (name) => `${window.location.origin}/refer${name ? `?ref=${encodeURIComponent(name)}` : ""}`;
function ReferralLink({ name, flash }) {
  const url = referLink(name);
  const copy = async () => {
    try { await navigator.clipboard.writeText(url); flash("קישור ההפניה הועתק"); }
    catch { window.prompt("העתק את הקישור:", url); }
  };
  return (
    <button type="button" style={styles.referBtn} onClick={copy} title={url}>
      <Copy size={16} /> {name ? "העתק קישור הפניה אישי" : "העתק קישור לטופס ההפניה"}
    </button>
  );
}

// "גובה השקעה" in the lead card, typed right here. When the money is split
// across tracks, a new total keeps each track's percentage (see
// setAllocationTotal). Accepts 100000, 100,000, $100K or 1.5M.
const parseMoneyInput = (v) => {
  const t = String(v || "").replace(/[$,\s]/g, "").toUpperCase();
  if (!t) return 0;
  const m = t.match(/^(\d+(?:\.\d+)?)([KM])?$/);
  if (!m) return NaN;
  const mult = m[2] === "M" ? 1000000 : m[2] === "K" ? 1000 : 1;
  return Math.round(Number(m[1]) * mult);
};
function useBriefError() {
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!err) return undefined;
    const t = setTimeout(() => setErr(""), 5000);
    return () => clearTimeout(t);
  }, [err]);
  return [err, setErr];
}
function AmountDetail({ lead, canEdit, onSave }) {
  const [err, setErr] = useBriefError();
  const label = "גובה השקעה";
  if (!canEdit) return <Detail label={label} value={fmtMoney(lead.amount)} />;
  const alloc = allocationFromLead(lead);
  const st = allocationStatus(alloc);
  const tracked = alloc.rows.filter((r) => (Number(r.amount) || 0) > 0);
  const commit = (v) => {
    const n = parseMoneyInput(v);
    if (isNaN(n)) { setErr("סכום לא תקין, לא נשמר"); return; }
    if (n === (Number(lead.amount) || 0)) return;
    if (!tracked.length) { onSave(lead.id, { amount: n || "" }); return; }
    if (!n) { setErr("יש כסף במסלולים, ולכן הסכום לא נמחק. אפשר לנקות אותם בתמהיל"); return; }
    const payload = allocationPayload(setAllocationTotal(alloc, n));
    if (!payload) { setErr("המסלולים גבוהים מהסכום, לא נשמר"); return; }
    onSave(lead.id, payload);
  };
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>{label}</div>
      <div style={styles.detailValue}>
        <InlineText value={Number(lead.amount) ? fmtMoney(lead.amount) : ""} placeholder="הזן סכום" onCommit={commit} />
      </div>
      {tracked.length > 0 && (
        <div style={styles.detailSub}>
          <span>{tracked.length === 1 ? <>ב-<bdi>{tracked[0].track}</bdi></> : `מחולק ל-${tracked.length} מסלולים`}{st.state === "under" ? ` · ${fmtMoney(st.diff)} לא שויכו` : ""}</span>
        </div>
      )}
      {err && <div style={{ ...styles.contactErr, textAlign: "inherit" }}>{err}</div>}
    </div>
  );
}
function Detail({ label, value }) {
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>{label}</div>
      <div style={styles.detailValue}>{value}</div>
    </div>
  );
}
function TextDetail({ label, value, placeholder, canEdit, onCommit, children }) {
  const cur = String(value || "").trim();
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>{label}</div>
      <div style={styles.detailValue}>{canEdit ? <InlineText value={cur} placeholder={placeholder} onCommit={(v) => { if (v !== cur) onCommit(v); }} /> : (cur || "—")}</div>
      {children}
    </div>
  );
}
// A date detail in the lead card that can be changed in place (see InlineDate).
function DateDetail({ label, value, canEdit, onCommit }) {
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>{label}</div>
      <div style={styles.detailValue}>
        {canEdit
          ? <InlineDate value={value} onCommit={onCommit} placeholder="קבע תאריך" inputStyle={{ width: "100%", minWidth: 0 }} />
          : (value || "—")}
      </div>
    </div>
  );
}
// The meeting: a day, an hour, and a ready event for the signed-in person's
// Google calendar (an hour long, on Israel time).
function MeetingTimes({ lead, canEdit, onSave, session }) {
  const d = parseDMY(lead.meeting_date);
  const time = clockText(lead.meeting_time);
  const p = (n) => String(n).padStart(2, "0");
  const day = (x) => `${x.getFullYear()}${p(x.getMonth() + 1)}${p(x.getDate())}`;
  let when = "";
  if (d && time) {
    const [h, m] = time.split(":").map(Number);
    const from = new Date(d.getFullYear(), d.getMonth(), d.getDate(), h, m), to = new Date(from.getTime() + 3600000);
    const stamp = (x) => `${day(x)}T${p(x.getHours())}${p(x.getMinutes())}00`;
    when = `${stamp(from)}/${stamp(to)}`;
  } else if (d) when = `${day(d)}/${day(addDays(d, 1))}`;
  const link = when && `https://calendar.google.com/calendar/render?${new URLSearchParams({
    action: "TEMPLATE", text: `פגישה עם ${lead.name}`, dates: when, ctz: "Asia/Jerusalem", authuser: session.email,
    details: [lead.phone && `טלפון: ${fmtPhone(lead.phone)}`, `הליד ב-CRM: ${window.location.origin}/?view=pipeline&lead=${lead.id}`].filter(Boolean).join("\n"),
  })}`;
  return (
    <div style={{ ...styles.detailGrid, marginBottom: 14 }} className="detail-grid">
      <DateDetail label="מועד הפגישה" value={lead.meeting_date || ""} canEdit={canEdit} onCommit={(v) => onSave(lead.id, { meeting_date: v })} />
      <div style={styles.detail}>
        <div style={styles.detailLabel}>שעה</div>
        <div style={styles.detailValue}>
          {canEdit ? <input type="time" dir="ltr" style={styles.timeInput} defaultValue={time} key={time} aria-label="שעת הפגישה"
            onBlur={(e) => { if (e.target.value !== time) onSave(lead.id, { meeting_time: e.target.value }); }} /> : (time || "—")}
        </div>
      </div>
      {link && <a href={link} target="_blank" rel="noopener noreferrer" style={{ ...styles.workBtn, alignSelf: "end" }}><CalendarPlus size={17} /> הוסף ליומן Google</a>}
    </div>
  );
}

// Campaign, changeable in place from the lead card. Listed campaigns come from a
// select dressed as text; "אחר…" swaps in a text box whose content becomes the
// stored campaign. Paused campaigns are offered too, in a group of their own: a
// pause only takes a campaign off the new-lead form, and a lead that is already
// here may well have come from one that has since ended.
function LeadCampaignDetail({ lead, canEdit, onSave }) {
  const { active, all } = useCampaigns();
  const value = String(lead.campaign || "").trim();
  const [typingOther, setTypingOther] = useState(false);
  const paused = all.filter((c) => !active.includes(c));
  const isCustom = !!value && !all.includes(value);
  if (!canEdit) return <Detail label="קמפיין" value={value || "—"} />;
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>קמפיין</div>
      <div style={styles.detailValue}>
        {typingOther ? (
          <InlineText value={isCustom ? value : ""} placeholder="שם הקמפיין" startOpen
            onCommit={(v) => { setTypingOther(false); if (v && v !== value) onSave(lead.id, { campaign: v }); }}
            onCancel={() => setTypingOther(false)} />
        ) : (
          <span className="inline-date" style={styles.inlineSelectWrap} title="לחץ לבחירת קמפיין. נשמר מיד">
            <select
              style={{ ...styles.inlineSelect, color: value ? KAPPA.ink : KAPPA.sub, fontWeight: value ? 700 : 500 }}
              value={isCustom ? "__custom" : value}
              aria-label="קמפיין"
              onChange={(e) => {
                const v = e.target.value;
                if (v === "__other") { setTypingOther(true); return; }
                if (v === "__custom" || v === value) return;
                onSave(lead.id, { campaign: v });
              }}>
              {!value && <option value="">בחר קמפיין</option>}
              {active.map((c) => <option key={c} value={c}>{c}</option>)}
              {paused.length > 0 && (
                <optgroup label="לא פעילים">
                  {paused.map((c) => <option key={c} value={c}>{c}</option>)}
                </optgroup>
              )}
              {isCustom && <option value="__custom">{value}</option>}
              <option value="__other">אחר…</option>
            </select>
            <ChevronDown size={14} className="inline-date-icon" style={styles.inlineSelectChevron} />
          </span>
        )}
      </div>
    </div>
  );
}
// Who referred the lead, and beside the name whether a fee is due to them. Not
// every referrer is paid, so nothing is assumed until someone marks it.
function ReferrerDetail({ lead, canEdit, onSave, onFee }) {
  const who = referrerOf(lead), mark = feeMark(lead);
  return (
    <TextDetail label="מפנה" value={who} placeholder="הוסף מפנה" canEdit={canEdit} onCommit={(v) => onSave(lead.id, { referrer: v })}>
      {(who || mark) && (canEdit
        ? <FeeMark value={mark} onPick={(m) => { if (m !== mark) onFee(lead, m); }} />
        : <div style={styles.detailSub}>{mark === FEE_YES ? "מגיעים דמי הפניה" : mark === FEE_NO ? "לא מגיעים דמי הפניה" : "דמי הפניה: עוד לא הוחלט"}</div>)}
    </TextDetail>
  );
}
function FeeMark({ value, onPick }) {
  return (
    <div style={{ marginTop: 8 }}>
      <div style={{ ...styles.detailSub, marginBottom: 5 }}>מגיעים לו דמי הפניה?</div>
      <div style={styles.feeRow} role="radiogroup" aria-label="מגיעים דמי הפניה">
        {[[FEE_YES, "כן"], [FEE_NO, "לא"], ["", "לא הוחלט"]].map(([v, label]) => (
          <button key={label} type="button" role="radio" aria-checked={value === v} onClick={() => onPick(v)} style={{ ...styles.feeBtn, ...(value === v ? styles.feeBtnOn : {}) }}>{label}</button>
        ))}
      </div>
    </div>
  );
}

// Click-to-edit text: plain text until clicked, then a small input that saves
// on Enter or when focus leaves, and drops the change on Esc.
function InlineText({ value, placeholder = "—", onCommit, onCancel, startOpen, inputStyle }) {
  const [editing, setEditing] = useState(!!startOpen);
  const [draft, setDraft] = useState(value || "");
  const inputRef = useRef(null);
  const cancelled = useRef(false);
  useEffect(() => { if (startOpen) { setDraft(value || ""); setEditing(true); } }, [startOpen]);
  useEffect(() => { if (editing && inputRef.current) { inputRef.current.focus(); inputRef.current.select(); } }, [editing]);
  if (editing) {
    return (
      <input ref={inputRef} style={{ ...styles.inlineTextInput, ...(inputStyle || {}) }} value={draft} placeholder={placeholder}
        onClick={(e) => e.stopPropagation()}
        onChange={(e) => setDraft(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") { e.preventDefault(); e.currentTarget.blur(); }
          if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); cancelled.current = true; e.currentTarget.blur(); }
        }}
        onBlur={() => {
          setEditing(false);
          if (cancelled.current) { cancelled.current = false; setDraft(value || ""); if (onCancel) onCancel(); return; }
          onCommit(draft.trim());
        }} />
    );
  }
  return (
    <button type="button" className="inline-date" style={styles.inlineDateBtn}
      onClick={(e) => { e.stopPropagation(); setDraft(value || ""); setEditing(true); }} title="לחץ לעריכה — נשמר מיד">
      <span style={value ? undefined : styles.inlineDateEmpty}>{value || placeholder}</span>
      <Pencil size={12} className="inline-date-icon" style={{ opacity: 0.4, flexShrink: 0 }} />
    </button>
  );
}

// The person in charge of the lead ("אחראי"), shown by name and changeable in place: a native select
// dressed as plain text, saved the moment a different person is picked (the
// regular update path, so the "owner changed" notification still fires).
function OwnerDetail({ lead, owners, canEdit, onSave }) {
  const { rows: userRows } = useUsers();
  const value = String(lead.owner || "").trim();
  const list = !value || owners.some((o) => o.toLowerCase() === value.toLowerCase()) ? owners : owners.concat([value]);
  return (
    <div style={styles.detail}>
      <div style={styles.detailLabel}>אחראי</div>
      <div style={{ ...styles.detailValue, color: KAPPA.ink }}>
        {canEdit ? (
          <span className="inline-date" style={styles.inlineSelectWrap} title="לחץ לבחירת אחראי. נשמר מיד">
            <select
              style={{ ...styles.inlineSelect, color: value ? KAPPA.ink : "#94A3B8", fontWeight: value ? 700 : 500 }}
              value={list.find((o) => o.toLowerCase() === value.toLowerCase()) || ""}
              aria-label="אחראי על הליד"
              onChange={(e) => { const v = e.target.value; if (v !== value) onSave(lead.id, { owner: v }); }}>
              <option value="">בלי אחראי</option>
              {list.map((o) => <option key={o} value={o}>{ownerLabel(o, userRows)}</option>)}
            </select>
            <ChevronDown size={14} className="inline-date-icon" style={styles.inlineSelectChevron} />
          </span>
        ) : (value ? ownerLabel(value, userRows) : "—")}
      </div>
    </div>
  );
}

// Click-to-edit date. Reads as plain text; one click opens the browser's date
// picker and the chosen date is saved straight away — no "עריכה" round trip.
// Typing is supported too: while a year is typed digit by digit the native
// input reports years like 0002 / 0202, so only a plausible, complete date is
// committed, and only after a short pause (or on blur / Enter). Esc cancels.
function InlineDate({ value, onCommit, placeholder = "—", inputStyle, disabled }) {
  const [editing, setEditing] = useState(false);
  const [local, setLocal] = useState("");
  // The latest typed value, read synchronously by blur/Enter — a blur can land
  // before React re-renders with the new state, and reading stale state there
  // would commit (or cancel) the wrong date.
  const localRef = useRef("");
  const inputRef = useRef(null);
  const timer = useRef(null);
  const committed = useRef(value || "");
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => { if (!editing) committed.current = value || ""; }, [value, editing]);
  useEffect(() => {
    if (!editing || !inputRef.current) return;
    inputRef.current.focus();
    try { if (inputRef.current.showPicker) inputRef.current.showPicker(); } catch { /* typing still works */ }
  }, [editing]);

  const plausible = (iso) => DATE_COMPLETE.test(iso) && Number(iso.slice(0, 4)) >= 2000 && Number(iso.slice(0, 4)) <= 2100;
  const commit = (iso) => {
    clearTimeout(timer.current);
    const dmy = iso ? isoToDMY(iso) : "";
    if (dmy === committed.current) return;
    committed.current = dmy;
    onCommit(dmy);
  };
  const open = (e) => {
    e.stopPropagation();
    if (disabled) return;
    localRef.current = dmyToISO(value);
    setLocal(localRef.current);
    setEditing(true);
  };

  if (editing) {
    return (
      <input
        ref={inputRef} type="date" dir="ltr" value={local}
        style={{ ...styles.inlineDateInput, ...(inputStyle || {}) }}
        aria-label="בחירת תאריך"
        onClick={(e) => e.stopPropagation()}
        onPointerDown={(e) => e.stopPropagation()}
        onChange={(e) => {
          const iso = e.target.value;
          localRef.current = iso;
          setLocal(iso);
          clearTimeout(timer.current);
          if (plausible(iso)) timer.current = setTimeout(() => commit(iso), 600);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") { e.preventDefault(); e.currentTarget.blur(); }
          if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); clearTimeout(timer.current); setEditing(false); }
        }}
        onBlur={() => {
          const cur = localRef.current;
          if (plausible(cur)) commit(cur);
          else if (cur === "") commit("");
          else clearTimeout(timer.current);
          setEditing(false);
        }}
      />
    );
  }
  return (
    <button type="button" className="inline-date" style={styles.inlineDateBtn} onClick={open} disabled={disabled}
      title={disabled ? undefined : "לחץ לבחירת תאריך — נשמר מיד"}>
      <span style={value ? undefined : styles.inlineDateEmpty}>{value || placeholder}</span>
      {!disabled && <CalendarClock size={13} className="inline-date-icon" style={{ opacity: 0.4, flexShrink: 0 }} />}
    </button>
  );
}

// Speaking instead of typing, with the browser's own speech recognition
// (Chrome, Edge, Safari). Where the browser has none, the button isn't shown.
const SpeechRec = typeof window !== "undefined" ? window.SpeechRecognition || window.webkitSpeechRecognition : undefined;
// Chrome on Android repeats earlier words when it listens continuously, so
// there each phrase is its own session and the next one starts by itself.
const ONE_PHRASE = typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent);
const DICTATE_ERRORS = {
  "not-allowed": "אין גישה למיקרופון. צריך לאשר אותה לאתר בהגדרות הדפדפן.",
  "service-not-allowed": "ההקלדה בדיבור חסומה בדפדפן או במכשיר הזה.",
  "audio-capture": "לא נמצא מיקרופון.",
  network: "אין כרגע חיבור לשירות זיהוי הדיבור. כדאי לנסות שוב.",
  "language-not-supported": "הדפדפן הזה לא תומך בהקלדה בדיבור בעברית.",
};
let stopOtherDictation = null; // only one box listens at a time
// Adds what is said to the end of the box's text, as it is being said. Typing
// in the box, saving, or closing it stops the listening at once.
function DictateBtn({ value, onText, box, disabled }) {
  const isMobile = useIsMobile();
  const [on, setOn] = useState(false);
  const [error, setError] = useState("");
  const live = useRef(null); // the current listening; null = whatever arrives is ignored
  const text = useRef(value); // the box's text as this button last knew it
  const sent = useRef([]); // dictated texts the box hasn't shown yet, and the one it shows
  const say = useRef(onText);
  say.current = onText;
  const drop = useCallback(() => {
    const cur = live.current;
    live.current = null;
    if (stopOtherDictation === drop) stopOtherDictation = null;
    setOn(false);
    if (cur && cur.rec) { try { cur.rec.abort(); } catch { /* already ended */ } }
  }, []);
  useEffect(() => drop, [drop]);
  useEffect(() => { if (disabled) drop(); }, [disabled, drop]);
  useEffect(() => {
    // Not the text that was dictated: someone typed, or the box was emptied.
    const at = sent.current.lastIndexOf(value);
    if (at >= 0) sent.current = sent.current.slice(at);
    else if (value !== text.current) { text.current = value; drop(); setError(""); }
    const el = box.current;
    if (!el) return;
    if (!value) el.style.height = "";
    else if (live.current) {
      // Long dictation: the box grows, and the newest words stay in view.
      if (el.scrollHeight > el.clientHeight) el.style.height = `${Math.min(el.scrollHeight + 4, 320)}px`;
      el.scrollTop = el.scrollHeight;
    }
  }, [value, box, drop]);
  const listen = (cur) => {
    const rec = new SpeechRec();
    rec.lang = "he-IL";
    rec.interimResults = true;
    rec.continuous = !ONE_PHRASE;
    const base = text.current;
    let heard = false;
    rec.onresult = (e) => {
      if (live.current !== cur || cur.rec !== rec) return;
      const said = Array.from(e.results, (x) => x[0].transcript.trim()).filter(Boolean).join(" ");
      if (!said) return;
      heard = true;
      cur.quiet = 0;
      text.current = base + (base && !/\s$/.test(base) ? " " : "") + said;
      sent.current.push(text.current);
      say.current(text.current);
    };
    rec.onerror = (e) => {
      if (live.current !== cur || e.error === "no-speech" || e.error === "aborted") return;
      cur.stopping = true;
      setError(DICTATE_ERRORS[e.error] || "ההקלדה בדיבור נעצרה. כדאי לנסות שוב.");
    };
    rec.onend = () => {
      if (live.current !== cur || cur.rec !== rec) return;
      // The browser ends the listening after a pause. It goes on until the
      // button is pressed, or until nothing was said several times in a row.
      if (!heard) cur.quiet += 1;
      if (cur.stopping || cur.quiet >= 3) { drop(); return; }
      try { listen(cur); } catch { drop(); }
    };
    cur.rec = rec;
    rec.start();
  };
  const toggle = () => {
    if (on) {
      // stop() still delivers the last words; the box takes them as they come.
      if (live.current) { live.current.stopping = true; try { live.current.rec.stop(); } catch { drop(); } }
      setOn(false);
      return;
    }
    drop(); // a listening that was stopped but hasn't ended yet
    if (stopOtherDictation) stopOtherDictation();
    stopOtherDictation = drop;
    setError("");
    text.current = value;
    sent.current = [value];
    const cur = { rec: null, quiet: 0, stopping: false };
    live.current = cur;
    try { listen(cur); setOn(true); } catch { drop(); setError("ההקלדה בדיבור נעצרה. כדאי לנסות שוב."); return; }
    // With the cursor in the box Enter saves; on a phone that would open the keyboard.
    if (!isMobile && box.current) box.current.focus();
  };
  if (!SpeechRec) return null;
  return (
    <>
      <button type="button" disabled={disabled} aria-pressed={on} onClick={toggle}
        title={on ? "עצירת ההקלדה בדיבור" : "מדברים, והטקסט נכתב בהערה"}
        style={{ ...styles.dictateBtn, ...(on ? styles.dictateOn : {}), ...(disabled ? { opacity: 0.5, cursor: "default" } : {}) }}>
        {on ? <><Square size={13} fill="currentColor" className="dictate-live" /> מקשיב… לחיצה לעצירה</> : <><Mic size={16} /> הקלדה בדיבור</>}
      </button>
      {error && <div role="alert" style={{ ...styles.saveFailed, flexBasis: "100%", marginTop: 0 }}><AlertCircle size={16} style={{ flexShrink: 0 }} /> {error}</div>}
    </>
  );
}

// The lead's notes: newest first, each with its date and who wrote it. A new
// note is saved on its own, without opening any form.
function SummaryNotes({ lead, onSave, canEdit, myName, onDirty }) {
  const isMobile = useIsMobile();
  const entries = useMemo(() => noteEntries(lead.summary), [lead.summary]);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [failed, setFailed] = useState(false);
  const [all, setAll] = useState(false);
  // The note being edited is held by its full stored text, so an edit always
  // lands on the right note even if others were added meanwhile.
  const [editing, setEditing] = useState(null); // { raw, text }
  const draftBox = useRef(null), editBox = useRef(null);
  const dirty = draft.trim() !== "" || !!(editing && editing.text.trim() !== (entries.find((n) => n.raw === editing.raw) || {}).text);
  useEffect(() => { if (onDirty) onDirty(dirty); }, [dirty]); // eslint-disable-line react-hooks/exhaustive-deps
  const addNote = async () => {
    const text = draft.trim();
    if (!text || saving) return;
    setSaving(true);
    setFailed(false);
    const raw = newNote(text, myName);
    // While it's saving the text waits in the box; it leaves only once the
    // server has it, so a failed save loses nothing.
    const ok = await onSave(lead.id, (l) => ({ summary: withNote(l.summary, raw) }), { quiet: true });
    setSaving(false);
    if (ok) setDraft(""); else setFailed(true);
  };
  const change = async (fn) => {
    if (saving) return;
    setSaving(true);
    const ok = await onSave(lead.id, (l) => ({ summary: fn(parseNotes(l.summary)).map((n) => (typeof n === "string" ? n : n.raw)).join("\n") }));
    setSaving(false);
    if (ok) setEditing(null);
  };
  const saveEdit = () => {
    if (!editing.text.trim()) return;
    change((ns) => ns.map((n) => (n.raw === editing.raw ? noteRaw({ ...n, text: noteBody(editing.text) }) : n)));
  };
  const shown = all ? entries : entries.slice(0, 4);
  const enterSaves = (fn) => (e) => {
    // On a phone Enter is the only way to start a new line, so there it does.
    if (e.key === "Enter" && !e.shiftKey && !isMobile) { e.preventDefault(); fn(); }
  };
  return (
    <div style={styles.block}>
      <h3 style={styles.blockTitle}>הערות</h3>
      {canEdit && (
        <div style={{ marginBottom: entries.length ? 14 : 0 }}>
          <textarea ref={draftBox}
            style={{ ...styles.input, minHeight: draft ? 84 : 48, resize: "vertical", lineHeight: 1.5, ...(failed ? { borderColor: "#B42318" } : {}) }}
            placeholder="הוסף הערה…" aria-label="הערה חדשה" value={draft} readOnly={saving}
            onChange={(e) => { setDraft(e.target.value); setFailed(false); }}
            onKeyDown={enterSaves(addNote)}
          />
          {failed && <div style={styles.saveFailed}><AlertCircle size={16} style={{ flexShrink: 0 }} /> ההערה לא נשמרה. הטקסט נשאר כאן.</div>}
          <div style={styles.noteBtns}>
            {draft.trim() && <MainBtn style={{ ...styles.smallMain, marginTop: 0 }} disabled={saving} onClick={addNote}>{saving ? "שומר…" : failed ? "לנסות שוב" : "שמור הערה"}</MainBtn>}
            <DictateBtn value={draft} box={draftBox} disabled={saving} onText={(t) => { setDraft(t); setFailed(false); }} />
          </div>
        </div>
      )}
      {!entries.length && !canEdit && <div style={styles.histEmpty}>אין הערות.</div>}
      {entries.length > 0 && (
        <div style={styles.noteList}>
          {shown.map((n, i) => (
            <div key={`${n.raw}-${i}`} style={{ ...styles.noteItem, position: "relative" }}>
              {(n.date || n.by) && <div style={styles.noteDate}>{[n.date, n.by].filter(Boolean).join(" · ")}</div>}
              {editing && editing.raw === n.raw ? (
                <>
                  <textarea ref={editBox} style={{ ...styles.input, minHeight: 84, resize: "vertical", lineHeight: 1.5 }} value={editing.text} autoFocus aria-label="עריכת ההערה"
                    onChange={(e) => setEditing({ ...editing, text: e.target.value })}
                    onKeyDown={(e) => {
                      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setEditing(null); return; }
                      enterSaves(saveEdit)(e);
                    }} />
                  <div style={styles.noteBtns}>
                    <DictateBtn value={editing.text} box={editBox} disabled={saving} onText={(t) => setEditing((cur) => (cur ? { ...cur, text: t } : cur))} />
                  </div>
                  <div style={styles.noteEditBtns}>
                    <MainBtn style={styles.smallMain} disabled={!editing.text.trim() || saving} onClick={saveEdit}>{saving ? "שומר…" : "שמור"}</MainBtn>
                    <button style={styles.noteGhostBtn} disabled={saving} onClick={() => setEditing(null)}>ביטול</button>
                    <button style={{ ...styles.noteGhostBtn, color: "#B42318", marginInlineStart: "auto" }} disabled={saving} onClick={() => change((ns) => ns.filter((x) => x.raw !== n.raw))}>מחק הערה</button>
                  </div>
                </>
              ) : (
                <>
                  <p style={{ ...styles.noteText, ...(canEdit ? { paddingLeft: 30 } : {}) }}>{n.text}</p>
                  {canEdit && (
                    <button type="button" style={styles.noteEditIcon} title="עריכת הערה" aria-label="עריכת הערה" onClick={() => setEditing({ raw: n.raw, text: n.text })}><Pencil size={14} /></button>
                  )}
                </>
              )}
            </div>
          ))}
        </div>
      )}
      {entries.length > 4 && <button style={styles.callMoreBtn} onClick={() => setAll((v) => !v)}>{all ? "הצג פחות ▲" : `עוד ${countOf(entries.length - 4, "הערה אחת", "הערות")} ▼`}</button>}
    </div>
  );
}

// "חומר שיווקי במייל" — emails the lead the Kappa deck plus links to the site
// and Captain Kappa, from ofer@kappainv.com (n8n: Kappa CRM - Marketing Email).
// The workflow looks the address up in the Leads sheet by id and records
// marketing_sent_at / marketing_sent_by on the row; we mirror that locally.
// Two wordings: one thanks for a call that took place, the other introduces.
const MARKETING_FROM = "ofer@kappainv.com";
// "12/12/2026 10:30" as "12/12/26": both buttons sit on one line.
const shortDay = (s) => String(s || "").split(" ")[0].replace(/\d{2}(\d{2})$/, "$1");
const hasTalked = (lead) => !!parseDMY(lead.last_contact) || ["meeting", "future", "interested", "closed"].includes(lead.stage)
  || (!!parseDMY(lead.meeting_date) && parseDMY(lead.meeting_date) <= startOfToday());
function MarketingEmailButton({ lead, canEdit, onSave, myName }) {
  const [confirming, setConfirming] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [talked, setTalked] = useState(true);
  const email = String(lead.email || "").trim(), hasEmail = EMAIL_OK.test(email);
  const sentAt = String(lead.marketing_sent_at || "").trim();
  if (!canEdit) return sentAt ? <div style={{ ...styles.dialogNote, ...styles.marketingCell }}>חומר שיווקי נשלח במייל ב-{sentAt.split(" ")[0]}</div> : null;

  const send = async () => {
    if (sending) return;
    setSending(true);
    setError("");
    try {
      const out = await callServer(API.sendMarketing, { id: lead.id, sent_by: myName, wording: talked ? "after_call" : "before_call" });
      if (!out || !out.ok) throw new Error((out && out.error) || "failed");
      setConfirming(false);
      await onSave(lead.id, { marketing_sent_at: out.sent_at || "", marketing_sent_by: out.sent_by || "" }, { message: `החומר השיווקי נשלח ל${dash(lead.name)}` });
    } catch (e) {
      setError(e.message === "lead_not_found" ? "הליד לא נמצא בגיליון. רענן את הדף ונסה שוב." : "המייל לא נשלח. נסה שוב, ואם זה חוזר פנה לאריה.");
    } finally {
      setSending(false);
    }
  };
  return (
    <div style={styles.marketingCell}>
      <button type="button" style={{ ...styles.marketingBtn, ...(sentAt ? styles.marketingBtnSent : {}), opacity: hasEmail ? 1 : 0.6, cursor: hasEmail ? "pointer" : "not-allowed" }}
        disabled={!hasEmail} title={hasEmail ? `המצגת וקישורים לאתר ולקפטן קאפה, מ-${MARKETING_FROM}` : "צריך להוסיף לליד כתובת מייל"}
        onClick={() => { setError(""); setTalked(hasTalked(lead)); setConfirming(true); }}>
        {sentAt ? <><CheckCircle2 size={16} style={{ flexShrink: 0 }} /><span>נשלח במייל <bdi>{shortDay(sentAt)}</bdi></span></> : <><Mail size={16} style={{ flexShrink: 0 }} /> {hasEmail ? "חומר שיווקי במייל" : "במייל: חסרה כתובת"}</>}
      </button>
      {confirming && (
        <Dialog title={`חומר שיווקי ל${dash(lead.name)}`} sub={<>מעופר אל <bdi dir="ltr">{email}</bdi></>} busy={sending} onClose={() => setConfirming(false)}>
          <p style={styles.dialogText}>המצגת מצורפת למייל, עם קישורים לאתר ולקפטן קאפה.</p>
          {sentAt && <div style={{ ...styles.dupBox, marginBottom: 12 }}><AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} /><div>החומר כבר נשלח לליד הזה ב-{sentAt}.</div></div>}
          <div style={styles.dialogLabel}>איך המייל נפתח</div>
          <div style={styles.segRow} role="radiogroup" aria-label="נוסח המייל">
            {[[true, "כבר דיברנו"], [false, "עוד לא דיברנו"]].map(([v, label]) => (
              <button key={label} type="button" role="radio" aria-checked={talked === v} onClick={() => setTalked(v)} style={{ ...styles.segBtn, ...(talked === v ? styles.segBtnOn : {}) }}>{label}</button>
            ))}
          </div>
          <div style={styles.dialogNote}>{talked ? "\"תודה על השיחה, היה נעים להכיר. כפי שסיכמנו, אני שולח לך כמה חומרים\"" : "\"אני עופר מקבוצת קאפה. לפני שנדבר, אני שולח לך כמה חומרים\""}</div>
          {error && <div style={styles.saveFailed}><AlertCircle size={16} style={{ flexShrink: 0 }} /> {error}</div>}
          <div style={styles.dialogBtns}>
            <MainBtn disabled={sending} onClick={send}>{sending ? "שולח…" : sentAt ? "שלח שוב" : "שלח"}</MainBtn>
            <SideBtn disabled={sending} onClick={() => setConfirming(false)}>ביטול</SideBtn>
          </div>
        </Dialog>
      )}
    </div>
  );
}

// "חומר שיווקי ב-WhatsApp" — opens the lead's WhatsApp chat with the message
// already written. It goes out from the WhatsApp of whoever is signed in, and
// only once they press send there, so the message is signed with their name.
// A link can't carry a file, so the deck goes as a link. It is the same Drive
// file the email attaches: a new version uploaded there keeps this address.
const DECK_LINK = "https://drive.google.com/file/d/1NI2MZT5NkCWGwPknSOf8wh_FmDtCUKez/view";
const SITE_LINK = "https://www.kapparealestate.co.il/";
const CAPTAIN_LINK = "https://captain.kapparealestate.co.il/";
// How people sign to investors. Someone who isn't here signs with their first
// name if it is written in Hebrew, and otherwise as Kappa.
const SIGN_AS = { "ofer@kappainv.com": "עופר", "arie@kappainv.com": "אריה" };
const signName = (email, name) => {
  const first = String(name || "").trim().split(/\s+/)[0];
  return SIGN_AS[String(email || "").trim().toLowerCase()] || (/^[א-ת]/.test(first) ? first : "");
};
// Questions and next steps with investors go to Ofer, whoever sends the message.
const CONTACT = { first: "עופר", name: "עופר מושקוביץ", phone: "054-2376933" };
function marketingText({ lead, talked, from }) {
  const byContact = from === CONTACT.first;
  const first = String(lead.name || "").trim().split(/\s+/)[0];
  return [
    first ? `הי ${first},` : "הי,",
    ...(talked
      ? ["תודה על השיחה, היה נעים להכיר.", "כפי שסיכמנו, הנה החומרים על קבוצת קאפה:"]
      : [from ? `אני ${from} מקבוצת קאפה.` : "כאן קבוצת קאפה.", byContact ? "לפני שנדבר, הנה כמה חומרים להיכרות איתנו:" : "הנה כמה חומרים להיכרות איתנו:"]),
    "",
    "*מצגת קבוצת קאפה*",
    DECK_LINK,
    "",
    "*אתר קאפה*",
    SITE_LINK,
    "",
    "*קפטן קאפה*, העוזר הדיגיטלי שלנו לכל שאלה על ההשקעה",
    CAPTAIN_LINK,
    "",
    byContact
      ? `אשמח לענות על כל שאלה${talked ? "" : " ולתאם שיחה"}, כאן או בטלפון ${CONTACT.phone}.`
      : `${talked ? "לכל שאלה ולהמשך התהליך" : "לכל שאלה ולתיאום שיחה"} אפשר לפנות ל${CONTACT.name}: ${CONTACT.phone}`,
    from || "קבוצת קאפה",
  ].join("\n");
}
function MarketingWhatsAppButton({ lead, canEdit, onSave, myName, myEmail }) {
  const [asking, setAsking] = useState(false);
  const [talked, setTalked] = useState(true);
  const chat = waLink(lead.phone);
  const opened = (noteEntries(lead.summary).find((n) => n.text === WA_NOTE) || {}).date || "";
  if (!canEdit) return opened ? <div style={{ ...styles.dialogNote, ...styles.marketingCell }}>{WA_NOTE} ב-{opened}</div> : null;
  if (!chat) return null;
  const text = marketingText({ lead, talked, from: signName(myEmail, myName) });
  const onOpen = () => {
    // One line a day is enough, however many times the chat was opened.
    if (opened !== todayStr()) {
      onSave(lead.id, (l) => ({ summary: withNote(l.summary, newNote(WA_NOTE, myName)) }), { message: "ההודעה מוכנה ב-WhatsApp. נשאר ללחוץ שם על שליחה" });
    }
    setTimeout(() => setAsking(false), 300); // after the browser has followed the link
  };
  return (
    <div style={styles.marketingCell}>
      <button type="button" style={{ ...styles.marketingBtn, ...(opened ? styles.marketingBtnSent : {}), cursor: "pointer" }}
        title="הודעה מוכנה עם קישורים למצגת, לאתר ולקפטן קאפה, מה-WhatsApp שלך"
        onClick={() => { setTalked(hasTalked(lead)); setAsking(true); }}>
        <MessageCircle size={16} style={{ flexShrink: 0 }} />{opened ? <span>נפתח ב-WhatsApp <bdi>{shortDay(opened)}</bdi></span> : "חומר שיווקי ב-WhatsApp"}
      </button>
      {asking && (
        <Dialog title={`חומר שיווקי ל${dash(lead.name)}`} sub={<>ב-WhatsApp אל <bdi dir="ltr">{fmtPhone(lead.phone)}</bdi></>} onClose={() => setAsking(false)}>
          {opened && <div style={{ ...styles.dupBox, marginBottom: 12 }}><AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} /><div>ההודעה כבר נפתחה לליד הזה ב-{opened}. אם היא נשלחה, רואים אותה בשיחה.</div></div>}
          <div style={styles.segRow} role="radiogroup" aria-label="נוסח ההודעה">
            {[[true, "כבר דיברנו"], [false, "עוד לא דיברנו"]].map(([v, label]) => (
              <button key={label} type="button" role="radio" aria-checked={talked === v} onClick={() => setTalked(v)} style={{ ...styles.segBtn, ...(talked === v ? styles.segBtnOn : {}) }}>{label}</button>
            ))}
          </div>
          <div style={styles.waPreview} aria-label="ההודעה">
            {text.split("\n").map((line, i) => <div key={i} style={{ minHeight: 10 }}>{/^https:/.test(line) ? <span dir="ltr" style={styles.waPreviewLink}>{line}</span>
              : line.split("*").map((bit, k) => (k % 2 ? <b key={k}>{bit}</b> : bit))}</div>)}
          </div>
          <div style={styles.dialogNote}>ההודעה תיפתח מוכנה ב-WhatsApp שלך. אפשר לשנות אותה שם, והיא יוצאת רק כשלוחצים שם על שליחה.</div>
          <div style={styles.dialogBtns}>
            <a href={`${chat}?text=${encodeURIComponent(text)}`} target="_blank" rel="noopener noreferrer" onClick={onOpen} style={{ ...styles.mainBtn, ...styles.waOpen }}><MessageCircle size={18} /> פתיחה ב-WhatsApp</a>
            <SideBtn onClick={() => setAsking(false)}>ביטול</SideBtn>
          </div>
        </Dialog>
      )}
    </div>
  );
}

// Two ways in: paste a link to the Google Meet "Take notes for me" doc
// (for reference — Google doesn't expose an API to fetch its content), or
// paste the transcript/notes text itself and have AI condense it. The link
// and the AI summary are saved as their own fields, separate from the notes.
function MeetingAISummary({ lead, onSave, canEdit, onDirty }) {
  const [link, setLink] = useState(lead.meeting_link || "");
  const [transcript, setTranscript] = useState(lead.transcript_text || "");
  const [summarizing, setSummarizing] = useState(false);
  const [error, setError] = useState("");
  const typingLink = useRef(false);
  useEffect(() => { if (!typingLink.current) setLink(lead.meeting_link || ""); }, [lead.meeting_link]);
  const dirty = transcript.trim() !== String(lead.transcript_text || "").trim();
  useEffect(() => { if (onDirty) onDirty(dirty); }, [dirty]); // eslint-disable-line react-hooks/exhaustive-deps
  const summarize = async () => {
    const text = transcript.trim();
    if (!text || summarizing) return;
    setSummarizing(true);
    setError("");
    try {
      const summary = String((await callServer(API.summarize, { text })).summary || "").trim();
      if (!summary) throw new Error("empty");
      await onSave(lead.id, { transcript_text: text, ai_summary: summary }, { message: "הסיכום מוכן ונשמר" });
    } catch {
      setError("הסיכום נכשל. נסה שוב, ואם זה חוזר פנה לאריה.");
    } finally {
      setSummarizing(false);
    }
  };
  const result = lead.ai_summary && (
    <div style={styles.aiSummaryResult}>
      <div style={{ ...styles.summaryLabel, color: KAPPA.tealDark }}>סיכום AI</div>
      <p style={styles.summaryText}>{lead.ai_summary}</p>
    </div>
  );
  const open = lead.meeting_link && (
    <a href={lead.meeting_link} target="_blank" rel="noopener noreferrer" style={styles.meetingLinkOpen}><ArrowLeft size={14} /> פתח את מסמך הפגישה</a>
  );
  if (!canEdit) return <>{open}{result}</>;
  return (
    <div>
      {result}
      <Field label="קישור למסמך של Google Meet">
        <input style={styles.input} dir="ltr" placeholder="https://docs.google.com/…" value={link}
          onFocus={() => { typingLink.current = true; }}
          onChange={(e) => setLink(e.target.value)}
          onBlur={() => { typingLink.current = false; if (link.trim() !== (lead.meeting_link || "")) onSave(lead.id, { meeting_link: link.trim() }); }} />
      </Field>
      {open}
      <Field label="תמלול או סיכום הפגישה, להדבקה">
        <textarea style={{ ...styles.input, minHeight: 90, resize: "vertical" }} value={transcript} onChange={(e) => setTranscript(e.target.value)} placeholder="הדבק כאן את הטקסט מ-Take notes for me" />
      </Field>
      <MainBtn style={styles.smallMain} disabled={!transcript.trim() || summarizing} onClick={summarize}>{summarizing ? "מסכם…" : "סכם עם AI"}</MainBtn>
      {error && <div style={styles.saveFailed}><AlertCircle size={16} style={{ flexShrink: 0 }} /> {error}</div>}
    </div>
  );
}

// ============ Add ============
// Made for someone on the phone: a name, a number and where they came from.
// Everything else waits behind "עוד פרטים" or can be filled in later.
function AddLead({ onClose, guard, onSave, onOpenLead, leads = [], session, owners = [], myName }) {
  const blank = {
    name: "", phone: "", email: "", campaign: "", referrer: "", referral_fee: "", contact2_name: "", contact2_phone: "",
    stage: "new", next_call: "", meeting_date: "", last_contact: "",
    // Ofer follows up new leads by default (same default as call tasks and the
    // public referral form); falls back to the signed-in user if he isn't an
    // assignable owner here.
    owner: owners.includes(DEFAULT_TASK_OWNER) ? DEFAULT_TASK_OWNER : ((session && session.email) || ""),
  };
  const [f, setF] = useState(blank);
  const [note, setNote] = useState("");
  const [more, setMore] = useState(false);
  const [alloc, setAlloc] = useState(() => allocationFromRows([], ""));
  const [saving, setSaving] = useState(false);
  const [asking, setAsking] = useState(false);
  const set = (k, v) => setF((p) => ({ ...p, [k]: v }));
  const dirty = !!note.trim() || Object.keys(blank).some((k) => f[k] !== blank[k]) || allocationStatus(alloc).allocated > 0 || Number(alloc.total) > 0;
  const requestClose = () => { if (dirty && !saving) setAsking(true); else onClose(); };
  const typing = useRef(false);
  typing.current = dirty && !saving;
  useEffect(() => {
    guard.current = () => { if (!typing.current) return true; setAsking(true); return false; };
    return () => { guard.current = null; };
  }, [guard]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") requestClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });
  const emailOk = !f.email.trim() || EMAIL_OK.test(f.email.trim());
  const phoneOk = !f.phone.trim() || normPhone(f.phone).length >= 9;
  // Warn (never block) when the phone / email / name already exists — a
  // duplicate lead is the most expensive data-quality mistake to unpick later.
  const dupes = useMemo(() => {
    const phone = normPhone(f.phone), email = normText(f.email), name = normText(f.name);
    return leads.filter((l) => (phone.length >= 9 && (normPhone(l.phone) === phone || normPhone(l.contact2_phone) === phone))
      || (!!email && normText(l.email) === email) || (name.length > 2 && normText(l.name) === name)).slice(0, 3);
  }, [leads, f.phone, f.email, f.name]);
  const missing = !f.name.trim() ? "חסר שם" : !phoneOk ? "הטלפון לא תקין" : !emailOk ? "המייל לא תקין"
    : f.stage === "future" && !parseDMY(f.next_call) ? "חסר מועד לשיחה הבאה"
    : allocationStatus(alloc).state === "over" ? "המסלולים גבוהים מהסכום" : "";
  const submit = async () => {
    if (missing || saving) return;
    setSaving(true);
    const ok = await onSave({ ...f, name: f.name.trim(), campaign: f.campaign === OTHER ? "" : f.campaign, referral_fee: f.referrer.trim() ? f.referral_fee : "",
      summary: note.trim() ? newNote(note, myName) : "", ...allocationPayload(alloc) });
    if (!ok) setSaving(false); // the form stays, with everything that was typed
  };
  return (
    <div style={styles.overlay} onClick={requestClose}>
      <div style={styles.drawer} className="lead-drawer" role="dialog" aria-modal="true" aria-label="ליד חדש" onClick={(e) => e.stopPropagation()}>
        <div style={styles.drawerHead}>
          <h2 style={{ ...styles.dialogTitle, margin: 0 }}>ליד חדש</h2>
          <button style={styles.iconBtn} onClick={requestClose} aria-label="סגור"><X size={20} /></button>
        </div>
        <div style={styles.drawerBody} className="drawer-body">
          <Field label="שם מלא"><input style={styles.input} autoFocus value={f.name} onChange={(e) => set("name", e.target.value)} autoComplete="off" /></Field>
          <Field label="טלפון">
            <input style={{ ...styles.input, ...(phoneOk ? {} : styles.inputInvalid) }} type="tel" value={f.phone} onChange={(e) => set("phone", e.target.value)} dir="ltr" autoComplete="off" />
          </Field>
          {dupes.length > 0 && (
            <div style={styles.dupBox}>
              <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <strong>ייתכן שהליד כבר קיים:</strong>
                {dupes.map((d) => (
                  <button key={d.id} type="button" style={styles.dupLink} onClick={() => onOpenLead(d)}>
                    <span><bdi>{d.name}</bdi>{d.phone ? <> · <bdi dir="ltr">{fmtPhone(d.phone)}</bdi></> : null} · {stageOf(d.stage).label}</span> <ArrowLeft size={15} style={{ flexShrink: 0 }} />
                  </button>
                ))}
              </div>
            </div>
          )}
          <CampaignField value={f.campaign} onChange={(v) => set("campaign", v)} />
          <Field label="מי הפנה, אם מישהו הפנה"><input style={styles.input} value={f.referrer} onChange={(e) => set("referrer", e.target.value)} autoComplete="off" /></Field>
          {f.referrer.trim() && <div style={{ marginTop: -6, marginBottom: 14 }}><FeeMark value={f.referral_fee} onPick={(v) => set("referral_fee", v)} /></div>}
          <Field label="הערה"><textarea style={{ ...styles.input, minHeight: 72, resize: "vertical", lineHeight: 1.5 }} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
          <button type="button" style={styles.moreBtn} aria-expanded={more} onClick={() => setMore((v) => !v)}>
            <ChevronDown size={17} style={{ transform: more ? "rotate(180deg)" : "none" }} /> עוד פרטים: מייל, שיחה, שלב, השקעה
          </button>
          {more && (
            <>
              <Field label="מייל">
                <input style={{ ...styles.input, ...(emailOk ? {} : styles.inputInvalid) }} type="email" value={f.email} onChange={(e) => set("email", e.target.value)} dir="ltr" autoComplete="off" />
              </Field>
              <div style={styles.fieldRow}>
                <Field label="איש קשר נוסף"><input style={styles.input} value={f.contact2_name} onChange={(e) => set("contact2_name", e.target.value)} placeholder="שם" autoComplete="off" /></Field>
                <Field label="הטלפון שלו"><input style={styles.input} type="tel" dir="ltr" value={f.contact2_phone} onChange={(e) => set("contact2_phone", e.target.value)} autoComplete="off" /></Field>
              </div>
              <div style={styles.fieldRow}>
                <Field label="שלב">
                  <select style={styles.input} value={f.stage} onChange={(e) => set("stage", e.target.value)}>
                    {STAGES.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
                  </select>
                </Field>
                <OwnerField value={f.owner} owners={owners} onChange={(v) => set("owner", v)} />
              </div>
              {f.stage === "interested" && <div style={{ ...styles.dialogNote, marginTop: -4, marginBottom: 12 }}>אחרי השמירה ייפתח חלון התחלת הליווי. שום מייל לא יוצא לפני שתאשר.</div>}
              <div style={styles.fieldRow}>
                <DateField label={f.stage === "future" ? "השיחה הבאה (חובה בשלב הזה)" : "השיחה הבאה"} value={f.next_call} onChange={(v) => set("next_call", v)} />
                <DateField label="מועד פגישה" value={f.meeting_date} onChange={(v) => set("meeting_date", v)} />
              </div>
              <InvestmentsEditor value={alloc} onChange={setAlloc} />
            </>
          )}
          <MainBtn style={{ width: "100%", marginTop: 6 }} disabled={!!missing || saving} onClick={submit}>{saving ? "שומר…" : missing || "הוסף ליד"}</MainBtn>
        </div>
        {asking && <LeavePrompt what="הפרטים של הליד החדש עוד לא נשמרו." onStay={() => setAsking(false)} onLeave={onClose} />}
      </div>
    </div>
  );
}
// Owner picker: the known owners plus a free-text option, so a lead can be
// assigned to someone who has no lead yet.
function OwnerField({ value, owners, onChange }) {
  const { rows: userRows } = useUsers();
  const list = owners.includes(value) || !value ? owners : owners.concat([value]);
  const [custom, setCustom] = useState(false);
  return (
    <Field label="אחראי">
      {custom ? (
        <input style={styles.input} dir="ltr" autoFocus value={value} placeholder="name@kappainv.com"
          onChange={(e) => onChange(e.target.value)} onBlur={() => setCustom(false)} />
      ) : (
        <select style={styles.input} value={value || ""}
          onChange={(e) => { if (e.target.value === "__other") { setCustom(true); onChange(""); } else onChange(e.target.value); }}>
          <option value="">בלי אחראי</option>
          {list.map((o) => <option key={o} value={o}>{ownerLabel(o, userRows)}</option>)}
          <option value="__other">אחר…</option>
        </select>
      )}
    </Field>
  );
}

// The label is tied to the first box under it, so tapping it lands in the box
// and a screen reader says what the box is for.
function Field({ label, children }) {
  const id = React.useId();
  let tied = false;
  const inside = React.Children.map(children, (c) => {
    if (tied || !React.isValidElement(c) || !["input", "select", "textarea"].includes(c.type)) return c;
    tied = true;
    return React.cloneElement(c, { id: c.props.id || id });
  });
  return <div style={styles.field}><label style={styles.fieldLabel} htmlFor={tied ? id : undefined}>{label}</label>{inside}</div>;
}

// Native date picker that stores/reads dd/mm/yyyy so the sheet + logic stay unchanged.
// The input's `value` is driven by LOCAL state, not recomputed from the parent
// prop on every render. Native <input type="date"> reports "" for every
// in-progress keystroke while a segment is incomplete (e.g. typing the year
// digit by digit with day/month already filled) — that's normal, not a clear.
// If we fed that "" straight back into the parent and re-derived the DOM
// value from it, React would force the input's value to "", which resets
// ALL segments (day + month too), making the year impossible to finish
// typing. Keeping local state in sync with whatever the DOM just reported
// avoids fighting the browser mid-edit; we only propagate to the parent once
// a full valid date is typed (immediate feedback), or on blur if the field
// was left incomplete/cleared (explicit commit of the clear).
const DATE_COMPLETE = /^\d{4}-\d{2}-\d{2}$/;
function DateField({ label, value, onChange }) {
  const [localISO, setLocalISO] = useState(() => dmyToISO(value));
  const focusedRef = useRef(false);

  // Sync from the parent only when not actively focused/typing — e.g. the
  // form was reset (cancel/save) or switched to a different lead.
  useEffect(() => {
    if (!focusedRef.current) setLocalISO(dmyToISO(value));
  }, [value]);

  return (
    <Field label={label}>
      <input
        type="date"
        style={{ ...styles.input, minHeight: 44 }}
        value={localISO}
        dir="ltr"
        onFocus={() => { focusedRef.current = true; }}
        onChange={(e) => {
          const iso = e.target.value;
          setLocalISO(iso);
          if (DATE_COMPLETE.test(iso)) onChange(isoToDMY(iso));
        }}
        onBlur={() => {
          focusedRef.current = false;
          if (!DATE_COMPLETE.test(localISO) && localISO !== dmyToISO(value)) {
            // Left mid-typed or cleared — commit the clear rather than
            // silently keeping a stale value the field no longer shows.
            setLocalISO("");
            onChange("");
          }
        }}
      />
    </Field>
  );
}

// Campaign picker with a free-text "אחר" (other) option. The select and the
// custom-text field share one underlying value: choosing a listed campaign
// stores it directly; choosing "אחר" (or any legacy/custom value not in the
// list) reveals a text box, and whatever is typed there becomes the actual
// stored value — so reporting downstream sees the real campaign name, not
// a generic "אחר".
function CampaignField({ value, onChange }) {
  const { active, all } = useCampaigns();
  // A lead may already carry a campaign that has since been deactivated.
  // Hiding it would silently rewrite that lead's campaign on the next save,
  // so a deactivated campaign still in use stays selectable on that lead.
  const known = active.slice();
  if (value && all.includes(value) && !known.includes(value)) known.push(value);
  const isOther = !!value && !known.includes(value);
  const options = known.concat([OTHER]);
  return (
    <Field label="קמפיין">
      <select
        style={styles.input}
        value={isOther ? OTHER : (value || "")} aria-label="קמפיין"
        onChange={(e) => { const v = e.target.value; onChange(v === OTHER ? OTHER : v); }}
      >
        <option value="">מאיפה הגיע הליד?</option>
        {options.map((c) => <option key={c} value={c}>{c}</option>)}
      </select>
      {isOther && (
        <input
          style={{ ...styles.input, marginTop: 8 }}
          value={value === OTHER ? "" : value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="פרט…"
        />
      )}
    </Field>
  );
}

// ============ CSS ============
const css = `
  @import url('https://fonts.googleapis.com/css2?family=Heebo:wght@400;500;600;700;800&display=swap');
  * { box-sizing: border-box; }
  html, body { margin:0; overflow-x: hidden; max-width: 100%; }
  .nav-item:hover { background: rgba(255,255,255,0.06) !important; }
  .perm-seg-btn:not([aria-checked="true"]):not(:disabled):hover { background: #E2E8F0 !important; color: #475569 !important; }
  .lead-card:hover { box-shadow: 0 4px 16px rgba(0,0,0,0.10); transform: translateY(-1px); }
  .kpi-clickable { cursor: pointer; transition: box-shadow .15s, transform .15s; }
  .kpi-clickable:hover { box-shadow: 0 4px 16px rgba(0,0,0,0.10); transform: translateY(-1px); }
  .kpi-clickable:focus-visible { outline: 2px solid ${KAPPA.teal}; outline-offset: 2px; }
  .row-btn:hover { background: #F8FAFC; }
  .task-check:not(:disabled):not(.is-done):hover { border-color: ${KAPPA.teal} !important; background: ${KAPPA.tealSoft} !important; }
  .task-check:not(:disabled):not(.is-done):hover .task-check-box { border-color: ${KAPPA.teal} !important; }
  .task-check:not(:disabled):not(.is-done):hover .task-check-label { color: ${KAPPA.tealDark} !important; }
  .task-check.is-done:not(:disabled):hover { border-color: #6EE7B7 !important; }
  .search-clear:hover { background: #CBD5E1 !important; color: ${KAPPA.ink} !important; }
  .inline-date { transition: background .12s, border-color .12s; }
  .inline-date:not(:disabled):hover { background: ${KAPPA.tealSoft} !important; border-color: ${KAPPA.teal}55 !important; }
  .inline-date:not(:disabled):hover .inline-date-icon { opacity: 1 !important; color: ${KAPPA.tealDark} !important; }
  .table-row:hover { background: #F8FAFC; }
  .work-row { display: flex; align-items: center; gap: 18px; }
  .work-main { flex: 1; }
  .work-name:hover { color: ${KAPPA.action} !important; text-decoration: underline; text-underline-offset: 3px; }
  .work-btns > *:hover:not(.work-do) { border-color: ${KAPPA.teal} !important; background: ${KAPPA.tealSoft} !important; }
  input[type="search"]::-webkit-search-cancel-button { display: none; }
  input[type="checkbox"] { width: 17px; height: 17px; accent-color: ${KAPPA.action}; flex-shrink: 0; }
  @media (max-width: 1120px) {
    .work-row { flex-direction: column; align-items: stretch; gap: 12px; }
    .work-main > div:first-child { justify-content: space-between; }
    .work-btns > .work-do { flex: 1; }
  }
  .card-quick { opacity: 0; transition: opacity .12s; }
  .lead-card:hover .card-quick, .lead-card:focus-within .card-quick { opacity: 1; }
  button:focus-visible, a:focus-visible, select:focus-visible, [tabindex]:focus-visible {
    outline: 2px solid ${KAPPA.teal}; outline-offset: 2px; border-radius: 6px;
  }
  input:focus, select:focus, textarea:focus { outline: none; border-color: ${KAPPA.teal} !important; box-shadow: 0 0 0 3px ${KAPPA.teal}22; }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: #CBD5E1; border-radius: 8px; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .spin { animation: spin 1s linear infinite; }
  @keyframes dictateLive { 50% { opacity: .3 } }
  .dictate-live { animation: dictateLive 1.2s ease-in-out infinite; }
  @keyframes slideIn { from { transform: translateX(-30px); opacity:0 } to { transform:translateX(0); opacity:1 } }
  @keyframes toastIn { from { transform: translateY(20px); opacity:0 } to { transform:translateY(0); opacity:1 } }
  .cost-form-lg label { font-size: 15.5px !important; margin-bottom: 8px !important; }
  .cost-form-lg input, .cost-form-lg select { font-size: 17px !important; padding: 13px 16px !important; }
  .drawer-grid-2col { display: grid; grid-template-columns: 1fr 1fr; align-items: start; gap: 0 40px; }
  .drawer-grid-2col > div { min-width: 0; }
  @media (max-width: 900px) { .drawer-grid-2col { grid-template-columns: 1fr; } }
  @media (max-width: 768px) {
    .kpi-row { grid-template-columns: repeat(2, 1fr) !important; gap: 12px !important; }
    .dash-grid { grid-template-columns: 1fr !important; }
    .lead-drawer { width: 100vw !important; max-width: 100vw !important; }
    .work-snooze-text { display: none; }
    .work-name { min-height: 36px; }
    .inline-date, .inline-date select { min-height: 36px; }
    label:has(> input[type="checkbox"]) { min-height: 36px; }
    .work-btns { gap: 6px !important; }
    .work-btns > * { padding: 8px 10px !important; min-height: 44px !important; }
    .work-btns > a svg { display: none; }
    .journey-now { flex-direction: column; align-items: stretch !important; gap: 14px !important; }
    .journey-btns { flex-direction: column; align-items: stretch !important; gap: 6px !important; }
    .drawer-body { padding: 16px 16px 30px !important; }
    .detail-grid { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; }
    .user-add-grid { grid-template-columns: 1fr !important; }
  }
`;

const FONT = `"Heebo", "Assistant", -apple-system, "Segoe UI", sans-serif`;
const styles = {
  lTableWrap: { background: "#fff", borderRadius: 15, boxShadow: "0 1px 3px rgba(0,0,0,0.05)", overflowX: "auto", marginTop: 16 },
  lTable: { width: "100%", borderCollapse: "collapse", fontFamily: FONT, minWidth: 880 },
  lTh: { textAlign: "right", padding: "12px 14px", borderBottom: "1px solid #EAEEF3", background: "#F8FAFC", whiteSpace: "nowrap" },
  lThBtn: { display: "inline-flex", alignItems: "center", gap: 5, border: "none", background: "transparent", cursor: "pointer", fontFamily: FONT, fontSize: 14, fontWeight: 700, color: KAPPA.sub, padding: 0 },
  lThStatic: { fontSize: 14, fontWeight: 700, color: KAPPA.sub },
  lThArrow: { fontSize: 12, color: KAPPA.action },
  lTr: { borderBottom: "1px solid #F1F5F9", cursor: "pointer" },
  lTd: { padding: "10px 14px", fontSize: 15, color: KAPPA.graphite, verticalAlign: "middle", whiteSpace: "nowrap" },
  lTdName: { display: "flex", alignItems: "center", gap: 10 },
  lReferrer: { color: KAPPA.graphite, fontWeight: 600 },
  inlineDateBtn: { display: "inline-flex", alignItems: "center", gap: 6, border: "1px solid transparent", background: "transparent", borderRadius: 7, padding: "3px 7px", margin: "-4px -8px", fontFamily: "inherit", fontSize: "inherit", fontWeight: "inherit", color: "inherit", cursor: "pointer", fontVariantNumeric: "tabular-nums", maxWidth: "calc(100% + 16px)" },
  inlineDateEmpty: { color: KAPPA.sub, fontWeight: 500 },
  inlineTextInput: { fontFamily: FONT, fontSize: 14, fontWeight: 600, padding: "5px 8px", borderRadius: 8, border: `1.5px solid ${KAPPA.teal}`, color: KAPPA.ink, background: "#fff", width: "100%", minWidth: 0 },
  detailSub: { display: "flex", alignItems: "center", gap: 6, marginTop: 8, fontSize: 14, fontWeight: 600, color: KAPPA.graphite, minWidth: 0 },
  inlineSelectWrap: { position: "relative", display: "flex", alignItems: "center", border: "1px solid transparent", borderRadius: 7, margin: "-4px -8px", maxWidth: "calc(100% + 16px)", cursor: "pointer" },
  inlineSelect: { appearance: "none", WebkitAppearance: "none", MozAppearance: "none", border: "none", background: "transparent", fontFamily: "inherit", fontSize: "inherit", padding: "3px 7px 3px 26px", width: "100%", minWidth: 0, cursor: "pointer", textOverflow: "ellipsis", overflow: "hidden", whiteSpace: "nowrap", direction: "rtl" },
  inlineSelectChevron: { position: "absolute", left: 8, top: "50%", transform: "translateY(-50%)", opacity: 0.4, pointerEvents: "none", flexShrink: 0 },
  inlineDateInput: { fontFamily: FONT, fontSize: 14, padding: "5px 8px", borderRadius: 8, border: `1.5px solid ${KAPPA.teal}`, color: KAPPA.ink, background: "#fff", minWidth: 140 },
  lTableEmpty: { background: "#fff", borderRadius: 15, padding: "44px 20px", textAlign: "center", color: KAPPA.sub, fontSize: 14, marginTop: 16 },
  ageTag: { display: "inline-block", minWidth: 26, textAlign: "center", padding: "2px 8px", borderRadius: 20, background: "#F1F5F9", color: KAPPA.sub, fontSize: 14, fontWeight: 700 },
  ageTagStuck: { background: "#FEF2F2", color: "#B91C1C" },
  quickRow: { display: "flex", gap: 6, marginTop: 0},
  toastAction: { marginRight: "auto", border: "1px solid rgba(255,255,255,0.4)", background: "transparent", color: "#fff", borderRadius: 7, padding: "5px 12px", fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap" },
  userAddGrid: { display: "grid", gridTemplateColumns: "1.4fr 1fr 0.9fr", gap: 14, padding: "0 26px" },
  userAddFoot: { display: "flex", gap: 14, alignItems: "center", flexWrap: "wrap", padding: "14px 26px 22px" },
  taskShowDone: { display: "flex", alignItems: "center", gap: 7, fontSize: 14, color: KAPPA.graphite, cursor: "pointer", marginTop: 6 },
  taskList: { background: "#fff", borderRadius: 15, boxShadow: "0 1px 3px rgba(0,0,0,0.05)", overflow: "hidden" },
  taskRow: { display: "flex", alignItems: "center", gap: 12, padding: "13px 18px", borderTop: "1px solid #F1F5F9" },
  taskCheckBtn: { display: "inline-flex", alignItems: "center", gap: 8, flexShrink: 0, border: "1.5px solid #CBD5E1", background: "#fff", borderRadius: 9, padding: "6px 11px 6px 12px", fontFamily: FONT, transition: "border-color .15s, background .15s", minWidth: 112 },
  taskCheckBtnCompact: { padding: "6px", minWidth: 0},
  taskCheckBtnDone: { borderColor: "#A7F3D0", background: "#ECFDF5" },
  taskCheckBox: { width: 20, height: 20, borderRadius: 6, border: "2px solid #94A3B8", background: "#fff", display: "grid", placeItems: "center", flexShrink: 0, transition: "all .15s" },
  taskCheckBoxDone: { background: "#10B981", borderColor: "#10B981" },
  taskCheckLabel: { fontSize: 14, fontWeight: 700, whiteSpace: "nowrap" },
  taskMini: { display: "flex", alignItems: "flex-start", gap: 10, padding: "11px 0", borderBottom: "1px solid #EEF2F6" },
  taskMiniTitle: { fontSize: 16, fontWeight: 600, color: KAPPA.ink },
  taskMiniMeta: { fontSize: 14, color: KAPPA.sub, marginTop: 2 },
  taskMiniEditRow: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "5px 12px", fontSize: 14, color: KAPPA.sub, marginTop: 5},
  taskLate: { fontSize: 14, fontWeight: 700, color: "#B91C1C", background: "#FEF2F2", borderRadius: 6, padding: "2px 7px" },
  taskDelete: { border: "none", background: "transparent", color: KAPPA.sub, fontSize: 22, lineHeight: 1, cursor: "pointer", padding: 0, minWidth: 36, minHeight: 36 },
  histRow: { display: "flex", alignItems: "flex-start", gap: 10, padding: "9px 0", borderBottom: "1px solid #EEF2F6" },
  histDot: { width: 9, height: 9, borderRadius: "50%", marginTop: 6, flexShrink: 0 },
  histMain: { display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" },
  histFrom: { fontSize: 14, color: KAPPA.sub, fontWeight: 600 },
  histArrow: { fontSize: 14, color: KAPPA.sub },
  histTo: { fontSize: 14, fontWeight: 700 },
  histMeta: { fontSize: 14, color: KAPPA.sub, marginTop: 3 },
  histEmpty: { fontSize: 14, color: KAPPA.sub, padding: "4px 0" },
  noteList: { display: "flex", flexDirection: "column", gap: 8, margin: "4px 0 12px" },
  noteItem: { background: "#F8FAFC", border: "1px solid #EAEEF3", borderRadius: 10, padding: "11px 14px" },
  noteDate: { display: "block", fontSize: 14, fontWeight: 600, color: KAPPA.sub, marginBottom: 3 },
  noteText: { margin: 0, fontSize: 16, lineHeight: 1.6, color: KAPPA.ink, whiteSpace: "pre-wrap" },
  inputInvalid: { borderColor: "#EF4444" },
  fieldError: { fontSize: 14, color: "#B42318", fontWeight: 600, marginTop: 4 },
  dupBox: { display: "flex", gap: 9, alignItems: "flex-start", background: "#FFFBEB", border: "1px solid #FDE68A", color: "#92400E", borderRadius: 11, padding: "10px 12px", fontSize: 14, lineHeight: 1.6, marginBottom: 14 },
  dupRow: { fontSize: 14, fontWeight: 600, marginTop: 2 },
  app: { display: "flex", height: "100vh", fontFamily: FONT, background: "#F4F6F9", color: KAPPA.ink, direction: "rtl" },
  appMobile: { flexDirection: "column", height: "100dvh" },
  mainMobile: { paddingBottom: 68 },
  topbarMobile: { height: 58, padding: "0 14px", gap: 8 },
  contentMobile: { padding: "18px 14px 104px" },
  dueBadgeMobile: { padding: "8px 10px", minWidth: 0 },
  bottomNav: { position: "fixed", bottom: 0, left: 0, right: 0, height: 64, background: "#fff", borderTop: "1px solid #EAEEF3", display: "flex", alignItems: "stretch", justifyContent: "space-around", zIndex: 90, paddingBottom: "env(safe-area-inset-bottom)", boxShadow: "0 -2px 12px rgba(0,0,0,0.06)" },
  bottomNavItem: { flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 3, background: "none", border: "none", cursor: "pointer", fontFamily: FONT, padding: "8px 0" },
  fab: { position: "fixed", bottom: 80, left: 18, width: 56, height: 56, borderRadius: 28, background: KAPPA.action, color: "#fff", border: "none", display: "grid", placeItems: "center", cursor: "pointer", zIndex: 91, boxShadow: "0 6px 18px rgba(15,124,136,0.4)" },
  sidebar: { width: 240, background: "#1E2329", display: "flex", flexDirection: "column", padding: "22px 16px", flexShrink: 0 },
  brand: { display: "flex", alignItems: "center", gap: 12, marginBottom: 32, padding: "0 6px" },
  brandLogoWrap: { width: "100%", background: "#fff", borderRadius: 12, padding: "12px 14px", boxSizing: "border-box", display: "grid", placeItems: "center" },
  brandLogoImg: { width: "100%", maxWidth: 150, height: "auto", objectFit: "contain", display: "block" },
  nav: { display: "flex", flexDirection: "column", gap: 4, flex: 1 },
  navItem: { position: "relative", display: "flex", alignItems: "center", gap: 11, padding: "11px 13px", borderRadius: 10, border: "none", cursor: "pointer", fontSize: 14.5, fontWeight: 600, fontFamily: FONT, textAlign: "right", transition: "all .15s" },
  navActive: { position: "absolute", right: 0, top: "22%", height: "56%", width: 3, borderRadius: 3, background: KAPPA.teal },
  sidebarFoot: { marginTop: "auto" },
  addBtn: { width: "100%", display: "flex", alignItems: "center", justifyContent: "center", gap: 8, padding: "12px", borderRadius: 11, background: KAPPA.action, color: "#fff", border: "none", cursor: "pointer", fontSize: 14.5, fontWeight: 700, fontFamily: FONT },
  main: { flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" },
  topbar: { height: 66, background: "#fff", borderBottom: "1px solid #EAEEF3", display: "flex", alignItems: "center", gap: 12, padding: "0 26px", flexShrink: 0 },
  searchWrap: { display: "flex", alignItems: "center", gap: 9, background: "#F4F6F9", borderRadius: 10, padding: "0 14px", flex: 1, maxWidth: 520, minWidth: 0, position: "relative" },
  search: { border: "none", background: "transparent", outline: "none", fontSize: 16, padding: 0, height: 44, flex: 1, minWidth: 0, fontFamily: FONT, color: KAPPA.ink },
  searchClear: { width: 24, height: 24, borderRadius: "50%", border: "none", background: "#E2E8F0", color: KAPPA.sub, display: "grid", placeItems: "center", cursor: "pointer", padding: 0, flexShrink: 0 },
  refreshBtn: { width: 38, height: 38, borderRadius: 9, border: "1px solid #EAEEF3", background: "#fff", display: "grid", placeItems: "center", cursor: "pointer", color: KAPPA.graphite },
  dueBadge: { display: "flex", alignItems: "center", gap: 9, background: "#fff", color: KAPPA.sub, padding: "8px 13px", borderRadius: 9, fontSize: 15, fontWeight: 700, border: "1px solid #E2E8F0", cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap" },
  userChip: { display: "flex", alignItems: "center", gap: 8, background: "#F4F6F9", borderRadius: 30, padding: "5px 6px 5px 10px", flexShrink: 0 },
  userAvatarImg: { width: 30, height: 30, borderRadius: "50%", objectFit: "cover", flexShrink: 0 },
  userAvatarFallback: { width: 30, height: 30, borderRadius: "50%", background: KAPPA.action, color: "#fff", display: "grid", placeItems: "center", fontSize: 13, fontWeight: 700, flexShrink: 0 },
  userChipName: { fontSize: 14, fontWeight: 600, color: KAPPA.ink, whiteSpace: "nowrap" },
  userSignOutBtn: { width: 26, height: 26, borderRadius: "50%", border: "none", background: "transparent", color: KAPPA.sub, display: "grid", placeItems: "center", cursor: "pointer", flexShrink: 0 },
  loginWrap: { minHeight: "100dvh", width: "100%", display: "grid", placeItems: "center", background: "#F4F6F9", fontFamily: FONT, padding: 20 },
  loginCard: { width: "100%", maxWidth: 380, background: "#fff", borderRadius: 18, padding: "38px 32px", textAlign: "center", boxShadow: "0 10px 40px rgba(0,0,0,0.08)" },
  loginLogoWrap: { marginBottom: 18 },
  loginLogoImg: { width: 190, maxWidth: "100%", height: "auto", margin: "0 auto", display: "block" },
  loginTitle: { fontSize: 19, fontWeight: 800, color: KAPPA.ink, margin: "0 0 6px" },
  loginSub: { fontSize: 14, color: KAPPA.sub, margin: "0 0 26px", lineHeight: 1.6 },
  loginBtnWrap: { display: "flex", flexDirection: "column", alignItems: "center", gap: 10, minHeight: 44 },
  loginLoadingText: { fontSize: 14, color: KAPPA.sub },
  loginError: { marginTop: 18, background: "#FEF2F2", color: "#B42318", fontSize: 14, fontWeight: 600, borderRadius: 9, padding: "10px 14px", lineHeight: 1.5 },
  content: { flex: 1, overflowY: "auto", padding: "28px 30px" },
  pageTitle: { fontSize: 28, fontWeight: 800, margin: "0 0 6px", color: KAPPA.ink },
  pageSub: { fontSize: 15, color: KAPPA.sub, margin: "0 0 26px" },
  tabBar: { display: "flex", gap: 4, borderBottom: "1px solid #E8EDF2", margin: "6px 0 20px", overflowX: "auto" },
  tabBtn: { background: "none", border: "none", borderBottom: "3px solid transparent", padding: "13px 20px", fontSize: 16, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap", marginBottom: -1 },
  rangeWrap: { marginBottom: 18 },
  rangeBtns: { display: "flex", flexWrap: "wrap", gap: 8 },
  rangeBtn: { border: "1.5px solid #E2E8F0", borderRadius: 10, padding: "10px 18px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, transition: "all .15s" },
  rangeCustom: { display: "flex", gap: 16, marginTop: 14, flexWrap: "wrap", alignItems: "flex-end" },
  rangeDateField: { flex: "0 1 240px", minWidth: 190 },
  statGrid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 18, alignItems: "start" },
  statDivider: { height: 1, background: "#F1F5F9", margin: "12px 0" },
  convRow: { display: "flex", alignItems: "center", gap: 14, padding: "15px 4px", borderBottom: "1px solid #F8FAFC" },
  convLabel: { fontSize: 15, fontWeight: 700, color: KAPPA.ink },
  convMeta: { fontSize: 14, color: KAPPA.sub, marginTop: 3 },
  convRate: { fontSize: 22, fontVariantNumeric: "tabular-nums", fontWeight: 800, flexShrink: 0 },
  statTable: { width: "100%", borderCollapse: "collapse", fontFamily: FONT },
  th: { textAlign: "right", fontSize: 14, fontWeight: 700, color: KAPPA.sub, padding: "15px 16px", borderBottom: "1px solid #E8EDF2", whiteSpace: "nowrap" },
  thCenter: { textAlign: "center", fontSize: 14, fontWeight: 700, color: KAPPA.sub, padding: "15px 16px", borderBottom: "1px solid #E8EDF2", whiteSpace: "nowrap" },
  td: { textAlign: "right", fontSize: 15, fontVariantNumeric: "tabular-nums", color: KAPPA.graphite, padding: "17px 16px", borderBottom: "1px solid #F8FAFC", whiteSpace: "nowrap" },
  tdCenter: { textAlign: "center", fontSize: 15, fontVariantNumeric: "tabular-nums", color: KAPPA.graphite, padding: "17px 16px", borderBottom: "1px solid #F8FAFC", whiteSpace: "nowrap" },
  tdName: { textAlign: "right", fontSize: 15.5, fontWeight: 700, color: KAPPA.ink, padding: "17px 16px", borderBottom: "1px solid #F8FAFC" },
  costForm: { background: "#F8FAFC", border: "1px solid #E8EDF2", borderRadius: 12, padding: "20px 22px", margin: "6px 26px 18px" },
  costGrid: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 250px))", gap: "0 16px", justifyContent: "start" },
  costNoteCell: { maxWidth: 516 },
  costSaveBtn: { width: "auto", padding: "12px 32px", borderRadius: 10, background: KAPPA.action, color: "#fff", border: "none", fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, marginTop: 14 },
  fxRow: { display: "flex", gap: 16, flexWrap: "wrap", padding: "0 26px", alignItems: "flex-end" },
  cardHint: { fontSize: 14, color: KAPPA.sub, fontWeight: 500 },
  costHint: { fontSize: 14, color: KAPPA.sub, lineHeight: 1.8, margin: "14px 0 0" },
  cardFoot: { fontSize: 14, color: KAPPA.sub, lineHeight: 1.8, margin: 0, padding: "16px 26px 22px" },
  cellFirst: { paddingRight: 26 },
  nameWithTag: { display: "inline-flex", alignItems: "center", gap: 10, flexWrap: "wrap" },
  unlistedTag: { display: "inline-flex", alignItems: "center", padding: "5px 12px", borderRadius: 20, fontSize: 14, fontWeight: 700, whiteSpace: "nowrap", background: "#FEF4E2", color: "#B45309" },
  campItem: { padding: "18px 20px", borderBottom: "1px solid #EEF2F6" },
  campItemTop: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 },
  campItemName: { fontSize: 15.5, fontWeight: 700, color: KAPPA.ink },
  campItemActs: { display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 },
  addCampaignRow: { display: "flex", gap: 10, alignItems: "center", margin: "4px 26px 18px", maxWidth: 520 },
  addCampaignInput: { flex: 1, minWidth: 0, width: "auto", padding: "12px 15px", borderRadius: 10, border: "1.5px solid #E2E8F0", fontSize: 15, fontFamily: FONT, color: KAPPA.ink, background: "#fff", transition: "all .15s" },
  addCampaignBtn: { flexShrink: 0, width: "auto", padding: "12px 26px", borderRadius: 10, background: KAPPA.action, color: "#fff", border: "none", fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap" },
  campName: { background: "none", border: "none", padding: "8px 0", margin: "-8px 0", minWidth: 40, fontSize: 15.5, fontWeight: 700, color: KAPPA.ink, cursor: "pointer", fontFamily: FONT, textAlign: "right" },
  campMeta: { fontSize: 14, color: KAPPA.sub, marginTop: 4 },
  notifLabel: { fontSize: 17, fontWeight: 700, color: KAPPA.ink },
  notifGroupHead: { background: KAPPA.tealSoft, borderBottom: `2px solid ${KAPPA.teal}`, padding: "16px 26px", display: "flex", alignItems: "center", gap: 10 },
  notifGroupTitle: { fontSize: 18, fontWeight: 800, margin: 0, color: KAPPA.tealDark },
  notifGroupCount: { fontSize: 14, fontWeight: 700, color: KAPPA.tealDark, background: "#fff", border: `1px solid ${KAPPA.teal}55`, borderRadius: 20, padding: "3px 11px" },
  notifRow: { display: "flex", alignItems: "center", gap: 14, padding: "18px 26px", borderBottom: "1px solid #E8EDF2" },
  notifRowAlt: { background: "#FBFCFD" },
  notifRowLast: { borderBottom: "none" },
  notifLockNote: { display: "inline-flex", alignItems: "center", gap: 5, fontSize: 14, fontWeight: 700, color: KAPPA.tealDark, marginTop: 5 },
  permThFirst: { position: "sticky", right: 0, background: "#fff", zIndex: 2, minWidth: 200, fontSize: 15 },
  permTh: { textAlign: "center", padding: "18px 8px 14px", borderBottom: "1px solid #E8EDF2", minWidth: 200, verticalAlign: "bottom" },
  permUserName: { fontSize: 16.5, fontWeight: 800, color: KAPPA.ink, whiteSpace: "nowrap" },
  permUserRole: { display: "inline-block", marginTop: 6, fontSize: 14, fontWeight: 700, color: KAPPA.tealDark, background: KAPPA.tealSoft, borderRadius: 20, padding: "2px 11px" },
  permGroupRow: { background: KAPPA.tealSoft, borderTop: `2px solid ${KAPPA.teal}`, padding: "13px 24px", fontSize: 16.5, fontWeight: 800, color: KAPPA.tealDark, textAlign: "right" },
  permLabelCell: { position: "sticky", right: 0, zIndex: 1, padding: "16px 22px", borderBottom: "1px solid #EEF2F6", textAlign: "right", minWidth: 200 },
  permCell: { padding: "14px 8px", borderBottom: "1px solid #EEF2F6", textAlign: "center", verticalAlign: "middle" },
  permSeg: { display: "inline-flex", gap: 3, background: "#F1F5F9", border: "1px solid #E2E8F0", borderRadius: 11, padding: 3 },
  permSegBtn: { border: "none", background: "transparent", color: KAPPA.sub, borderRadius: 8, padding: "8px 10px", fontSize: 14.5, fontWeight: 700, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap", transition: "background .12s, color .12s" },
  permStatus: { display: "flex", alignItems: "center", justifyContent: "center", gap: 6, fontSize: 14, fontWeight: 700, marginTop: 8 },
  permDot: { width: 8, height: 8, borderRadius: "50%", flexShrink: 0 },
  campActions: { display: "inline-flex", gap: 8, flexWrap: "wrap", justifyContent: "center" },
  campCostBtn: { display: "inline-flex", alignItems: "center", gap: 6, border: `1px solid ${KAPPA.teal}`, background: KAPPA.tealSoft, color: KAPPA.tealDark, borderRadius: 10, padding: "9px 15px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap" },
  campToggleBtn: { display: "inline-flex", alignItems: "center", gap: 7, border: "1px solid #E2E8F0", borderRadius: 10, padding: "9px 16px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, flexShrink: 0 },
  statusPill: { display: "inline-flex", alignItems: "center", gap: 8, padding: "6px 13px", borderRadius: 20, fontSize: 14, fontWeight: 700, whiteSpace: "nowrap" },
  statusDot: { width: 9, height: 9, borderRadius: "50%", flexShrink: 0 },
  backBtn: { display: "inline-flex", alignItems: "center", gap: 6, background: "none", border: "none", color: KAPPA.tealDark, fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, padding: "4px 0", marginBottom: 10 },
  detailHead: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 16, flexWrap: "wrap" },
  detailActions: { display: "flex", gap: 10, flexShrink: 0 },
  rowActions: { display: "inline-flex", gap: 8, justifyContent: "center" },
  // auto-fit so the overview's five cards and the campaign screens' four each
  // fill the row without a second breakpoint.
  kpiRow: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 16, marginBottom: 24 },
  kpi: { background: "#fff", borderRadius: 16, padding: "20px 22px", boxShadow: "0 1px 3px rgba(0,0,0,0.05)" },
  kpiIcon: { width: 50, height: 50, borderRadius: 13, display: "grid", placeItems: "center", marginBottom: 16 },
  kpiValue: { fontSize: 30, fontWeight: 800, color: KAPPA.ink, lineHeight: 1.15, wordBreak: "break-word", fontVariantNumeric: "tabular-nums" },
  kpiValueText: { fontSize: 20, fontWeight: 800, lineHeight: 1.3, display: "inline-block" },
  kpiLabel: { fontSize: 15, color: KAPPA.sub, marginTop: 6, fontWeight: 500 },
  dashGrid: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: 18 },
  card: { background: "#fff", borderRadius: 15, boxShadow: "0 1px 3px rgba(0,0,0,0.05)", overflow: "hidden" },
  cardHead: { padding: "22px 26px 14px" },
  cardTitle: { fontSize: 18, fontWeight: 700, margin: 0, color: KAPPA.ink },
  barLabel: { fontSize: 15, color: KAPPA.graphite, width: 128, flexShrink: 0, fontWeight: 600 },
  barTrack: { flex: 1, height: 13, background: "#F1F5F9", borderRadius: 7, overflow: "hidden" },
  barFill: { height: "100%", borderRadius: 6, transition: "width .4s" },
  barCount: { fontSize: 15, fontVariantNumeric: "tabular-nums", fontWeight: 800, color: KAPPA.ink, minWidth: 28, textAlign: "left" },
  barRowLg: { display: "flex", alignItems: "center", gap: 16, padding: "13px 22px" },
  barLabelLg: { fontSize: 15, color: KAPPA.graphite, width: 150, flexShrink: 0, fontWeight: 600 },
  barTrackLg: { flex: 1, height: 15, background: "#F1F5F9", borderRadius: 8, overflow: "hidden" },
  barFillLg: { height: "100%", borderRadius: 8, transition: "width .4s" },
  barCountLg: { fontSize: 15, fontVariantNumeric: "tabular-nums", fontWeight: 800, color: KAPPA.ink, minWidth: 34, textAlign: "left" },
  recentRowLg: { width: "100%", display: "flex", alignItems: "center", gap: 14, padding: "13px 22px", border: "none", borderTop: "1px solid #F1F5F9", background: "transparent", cursor: "pointer", fontFamily: FONT, transition: "background .12s" },
  avatarDash: { width: 42, height: 42, borderRadius: 11, display: "grid", placeItems: "center", fontWeight: 700, fontSize: 15, flexShrink: 0 },
  recentNameLg: { fontSize: 15.5, fontWeight: 600, color: KAPPA.ink },
  recentMetaLg: { fontSize: 14, color: KAPPA.sub, marginTop: 3 },
  board: { display: "flex", gap: 14, alignItems: "flex-start", overflowX: "auto", paddingBottom: 10 },
  boardFit: { gap: 8, overflowX: "hidden" },
  // Longhands, not the `flex` shorthand: React clears a removed shorthand with
  // style.flex = "", which also wipes the column's own flexShrink: 0 — so
  // leaving fit mode used to leave the columns squeezed until a page reload.
  colFit: { flexGrow: 1, flexShrink: 1, flexBasis: 0, width: "auto", minWidth: 0, padding: 7 },
  colHeadFit: { gap: 6, padding: "4px 4px 3px" },
  colTitleFit: { fontSize: 14, minWidth: 0, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  colCountFit: { fontSize: 14, padding: "1px 7px", flexShrink: 0 },
  colSumFit: { fontSize: 14, padding: "0 4px 6px" },
  leadCardFit: { padding: "9px 9px", position: "relative" },
  quickFloat: { position: "absolute", top: 6, left: 6, display: "flex", gap: 4 },
  leadCardTopFit: { marginBottom: 6, minWidth: 0 },
  leadNameFit: { fontSize: 14, minWidth: 0, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", display: "block" },
  leadTagsFit: { gap: 4, marginBottom: 6 },
  leadFootFit: { flexDirection: "column", alignItems: "flex-start", gap: 3 },
  ellipsis: { maxWidth: "100%", minWidth: 0, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", display: "block" },
  pipeHeadTools: { display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" },
  fitBtn: { display: "flex", alignItems: "center", gap: 6, border: "1.5px solid #E2E8F0", background: "#fff", color: KAPPA.sub, padding: "8px 13px", borderRadius: 10, fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap" },
  fitBtnActive: { border: `1.5px solid ${KAPPA.teal}`, background: KAPPA.tealSoft, color: KAPPA.tealDark },
  pipeHead: { display: "flex", alignItems: "flex-start", justifyContent: "space-between", marginBottom: 8, flexWrap: "wrap", gap: 12 },
  pipeHeadMain: { display: "flex", alignItems: "flex-start", gap: 18, flexWrap: "wrap", flex: 1, minWidth: 0 },
  viewToggle: { display: "flex", gap: 4, background: "#EFF2F6", borderRadius: 10, padding: 4 },
  toggleBtn: { display: "flex", alignItems: "center", gap: 6, border: "none", background: "transparent", color: KAPPA.sub, padding: "8px 14px", borderRadius: 8, fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, minHeight: 36 },
  toggleActive: { background: "#fff", color: KAPPA.action, boxShadow: "0 1px 3px rgba(0,0,0,0.08)" },
  filterBar: { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", position: "relative", paddingTop: 2 },
  filterBtnWrap: { position: "relative" },
  filterBtn: { display: "flex", alignItems: "center", gap: 6, border: "1.5px solid #E2E8F0", background: "#fff", color: KAPPA.sub, padding: "8px 13px", borderRadius: 9, fontSize: 15, fontWeight: 600, cursor: "pointer", fontFamily: FONT, whiteSpace: "nowrap", minHeight: 38 },
  filterBtnActive: { border: `1.5px solid ${KAPPA.teal}`, background: KAPPA.tealSoft, color: KAPPA.tealDark },
  filterPopover: { position: "absolute", top: "calc(100% + 8px)", right: 0, zIndex: 40, background: "#fff", borderRadius: 12, border: "1px solid #EAEEF3", boxShadow: "0 10px 30px rgba(0,0,0,0.12)", padding: 14, minWidth: 250, maxWidth: "calc(100vw - 40px)", display: "flex", flexDirection: "column", gap: 10 },
  filterPopRow: { display: "flex", gap: 10 },
  filterPopField: { display: "flex", flexDirection: "column", gap: 4, flex: 1, minWidth: 0 },
  filterPopLabel: { fontSize: 14, color: KAPPA.sub, fontWeight: 700 },
  filterPopSelect: { width: "100%", padding: "8px 10px", borderRadius: 8, border: "1.5px solid #E2E8F0", fontSize: 14, fontFamily: FONT, color: KAPPA.ink, background: "#fff" },
  filterPopClear: { alignSelf: "flex-start", background: "none", border: "none", color: KAPPA.tealDark, fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, padding: 0 },
  filterCheckRow: { display: "flex", alignItems: "center", gap: 8, padding: "7px 2px", fontSize: 15, color: KAPPA.ink, cursor: "pointer" },
  filterCheckDot: { width: 8, height: 8, borderRadius: "50%", flexShrink: 0 },
  filterCheckCount: { fontSize: 14, color: KAPPA.sub, fontVariantNumeric: "tabular-nums", marginInlineStart: 12 },
  filterClearAll: { background: "none", border: "none", color: KAPPA.sub, fontSize: 14, fontWeight: 600, cursor: "pointer", fontFamily: FONT, textDecoration: "underline", padding: "8px 2px" },
  filterDateInput: { width: "100%", padding: "8px 8px", borderRadius: 8, border: "1.5px solid #E2E8F0", fontSize: 14, fontFamily: FONT, color: KAPPA.ink, background: "#fff" },
  stageSelect: { border: "1.5px solid #E2E8F0", borderRadius: 8, padding: "7px 10px", fontSize: 14, fontWeight: 600, fontFamily: FONT, color: KAPPA.ink, background: "#fff", cursor: "pointer", flexShrink: 0 },
  invWrap: { border: "1px solid #E8EEF0", borderRadius: 12, padding: 14, background: "#FAFCFD", marginBottom: 4 },
  invHead: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 },
  invRow: { background: "#fff", border: "1px solid #EEF2F4", borderRadius: 10, padding: 10, marginBottom: 8 },
  invRowTop: { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" },
  invCompound: { display: "flex", alignItems: "center", gap: 7, marginTop: 9, fontSize: 14, color: KAPPA.ink, cursor: "pointer" },
  invViewRow: { display: "flex", alignItems: "center", gap: 10, padding: "8px 0", borderBottom: "1px solid #EEF3F5" },
  invViewTrack: { flex: 1, fontSize: 14, fontWeight: 600, color: KAPPA.ink },
  invViewAmount: { fontSize: 14, fontWeight: 700, color: KAPPA.ink, direction: "ltr" },
  mixTotalRow: { display: "flex", alignItems: "center", gap: 10, marginBottom: 10 },
  mixTotalLabel: { fontSize: 14, fontWeight: 700, color: KAPPA.ink, flexShrink: 0 },
  mixTotalInput: { flex: 1, minWidth: 0, fontWeight: 700, textAlign: "left" },
  mixBar: { display: "flex", height: 10, borderRadius: 6, overflow: "hidden", background: "#EEF2F4", marginBottom: 10 },
  mixTrackName: { flex: "1 1 110px", minWidth: 0, display: "flex", alignItems: "center", gap: 7, fontSize: 14, fontWeight: 600, color: KAPPA.ink },
  mixDot: { width: 9, height: 9, borderRadius: 5, flexShrink: 0, display: "inline-block", marginInlineEnd: 6 },
  mixField: { display: "flex", alignItems: "center", gap: 4, flexShrink: 0 },
  mixUnit: { fontSize: 14, fontWeight: 700, color: KAPPA.sub },
  mixPctInput: { width: 62, padding: "9px 8px", textAlign: "left" },
  mixMoneyInput: { width: 104, padding: "9px 8px", textAlign: "left" },
  mixRowFoot: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginTop: 8, flexWrap: "wrap" },
  mixFillBtn: { padding: "4px 10px", borderRadius: 7, border: `1px dashed ${KAPPA.teal}`, background: "#fff", color: KAPPA.action, fontSize: 14, fontWeight: 700, fontFamily: FONT, cursor: "pointer", marginInlineStart: "auto" },
  mixStatus: { fontSize: 14, fontWeight: 700, marginTop: 4 },
  mixHint: { fontSize: 14, color: KAPPA.sub, marginTop: 4 },
  mixViewPct: { fontSize: 14, fontWeight: 700, color: KAPPA.sub, direction: "ltr", minWidth: 44, textAlign: "left" },
  invViewMode: { fontSize: 14, fontWeight: 600, minWidth: 78, textAlign: "left" },
  expandBtn: { width: "100%", padding: "8px", marginTop: 4, borderRadius: 8, border: "1px solid #E2E8F0", background: "#fff", color: KAPPA.action, fontWeight: 700, fontSize: 14, fontFamily: FONT, cursor: "pointer" },
  callMoreBtn: { display: "block", width: "100%", border: "none", borderTop: "1px solid #F1F5F9", background: "transparent", color: KAPPA.tealDark, fontSize: 14, fontWeight: 700, padding: "12px", cursor: "pointer", fontFamily: FONT },
  col: { width: 264, flexShrink: 0, background: "#EFF2F6", borderRadius: 14, padding: 10, maxHeight: "calc(100vh - 190px)", display: "flex", flexDirection: "column" },
  colHead: { display: "flex", alignItems: "center", gap: 8, padding: "6px 8px 4px" },
  colDot: { width: 9, height: 9, borderRadius: "50%" },
  colTitle: { fontSize: 14.5, fontWeight: 700, color: KAPPA.ink, flex: 1 },
  colCount: { fontSize: 14, fontWeight: 700, color: KAPPA.sub, background: "#fff", borderRadius: 20, padding: "2px 9px" },
  colSum: { fontSize: 14, color: KAPPA.tealDark, fontWeight: 700, padding: "0 8px 8px", fontVariantNumeric: "tabular-nums" },
  colBody: { display: "flex", flexDirection: "column", gap: 9, overflowY: "auto", flex: 1 },
  emptyCol: { textAlign: "center", fontSize: 14, color: KAPPA.sub, padding: "20px 0" },
  leadCard: { background: "#fff", borderRadius: 11, padding: "12px 13px", cursor: "pointer", borderRight: "3px solid", boxShadow: "0 1px 2px rgba(0,0,0,0.05)", transition: "all .15s" },
  leadCardTop: { display: "flex", alignItems: "center", gap: 9, marginBottom: 8 },
  avatarSm: { width: 32, height: 32, borderRadius: 8, display: "grid", placeItems: "center", fontWeight: 700, fontSize: 13, flexShrink: 0 },
  leadName: { fontSize: 16, fontWeight: 700, color: KAPPA.ink },
  leadSummary: { fontSize: 14, color: KAPPA.sub, lineHeight: 1.55, margin: "0 0 9px", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" },
  leadTags: { display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 9 },
  leadTag: { display: "inline-flex", alignItems: "center", gap: 3, fontSize: 14, fontWeight: 600, color: KAPPA.graphite, background: "#F1F5F9", borderRadius: 6, padding: "3px 8px" },
  leadFoot: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 },
  leadCampaign: { fontSize: 14, color: KAPPA.sub, fontWeight: 500, flex: 1 },
  leadCall: { display: "inline-flex", alignItems: "center", gap: 4, fontSize: 14, fontWeight: 600, flexShrink: 0 },
  journeyList: { display: "flex", flexDirection: "column", gap: 14 },
  journeyCard: { background: "#fff", borderRadius: 15, padding: "20px 22px", boxShadow: "0 1px 3px rgba(0,0,0,0.05)" },
  journeyHead: { display: "flex", alignItems: "center", gap: 13, marginBottom: 18},
  journeyMeta: { fontSize: 15, color: KAPPA.sub, marginTop: 4},
  linkBtn: { display: "inline-flex", alignItems: "center", gap: 5, background: KAPPA.tealSoft, color: KAPPA.tealDark, border: "none", borderRadius: 9, padding: "8px 14px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT },
  journeyBar: { display: "flex", alignItems: "flex-start", justifyContent: "flex-start", overflowX: "auto", paddingBottom: 4, gap: 0 },
  jStep: { display: "flex", flexDirection: "column", alignItems: "center", gap: 8, flex: "0 0 auto", width: 104},
  jDot: { width: 34, height: 34, borderRadius: "50%", border: "2px solid", display: "grid", placeItems: "center", fontWeight: 700, fontSize: 14, flexShrink: 0 },
  jLabel: { fontSize: 14, textAlign: "center", lineHeight: 1.35 },
  jLine: { flex: 1, height: 2, marginTop: 16, borderRadius: 2, minWidth: 12 },
  overlay: { position: "fixed", inset: 0, background: "rgba(20,25,32,0.5)", display: "flex", justifyContent: "flex-start", zIndex: 100, backdropFilter: "blur(2px)" },
  drawer: { width: 520, maxWidth: "92vw", height: "100%", background: "#fff", display: "flex", flexDirection: "column", boxShadow: "-8px 0 30px rgba(0,0,0,0.15)", animation: "slideIn .22s ease" },
  drawerMax: { width: "100vw", maxWidth: "100vw" },
  drawerHead: { display: "flex", alignItems: "center", justifyContent: "space-between", padding: "14px 20px", borderBottom: "1px solid #F1F5F9", flexShrink: 0, gap: 8 },
  iconBtn: { width: 36, height: 36, borderRadius: 9, border: "none", background: "#F4F6F9", display: "grid", placeItems: "center", cursor: "pointer", color: KAPPA.graphite },
  drawerBody: { flex: 1, overflowY: "auto", overflowX: "hidden", padding: "18px 22px 30px", minWidth: 0 },
  drawerName: { fontSize: 25, fontWeight: 800, margin: "0 0 14px", color: KAPPA.ink },
  contactRow: { display: "flex", gap: 8, margin: "0", flexWrap: "wrap" },
  contactCell: { flex: "1 1 140px", minWidth: 0, position: "relative", display: "flex", flexDirection: "column" },
  contactInput: { fontFamily: FONT, fontSize: 14, fontWeight: 600, padding: "10px 12px", borderRadius: 10, border: `1.5px solid ${KAPPA.teal}`, color: KAPPA.ink, background: "#fff", width: "100%", minWidth: 0, textAlign: "center" },
  contactAdd: { display: "flex", alignItems: "center", justifyContent: "center", gap: 8, padding: "10px", borderRadius: 10, background: "#fff", color: KAPPA.tealDark, border: `1.5px dashed ${KAPPA.teal}88`, fontSize: 15, fontWeight: 600, cursor: "pointer", fontFamily: FONT, minHeight: 44 },
  contactEditBtn: { position: "absolute", left: 6, top: 4, width: 36, height: 36, display: "flex", alignItems: "center", justifyContent: "center", borderRadius: 8, border: "none", background: "transparent", color: KAPPA.tealDark, opacity: 0.75, cursor: "pointer" },
  contactErr: { color: "#B42318", fontSize: 14, fontWeight: 600, marginTop: 5, textAlign: "center" },
  drawerNameInput: { fontSize: 20, fontWeight: 800, textAlign: "right", padding: "6px 10px" },
  noteEditIcon: { position: "absolute", left: 6, top: 6, width: 32, height: 32, display: "flex", alignItems: "center", justifyContent: "center", borderRadius: 7, border: "none", background: "transparent", color: KAPPA.sub, cursor: "pointer" },
  noteBtns: { display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", marginTop: 8 },
  dictateBtn: { display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 7, minHeight: 40, padding: "7px 14px", borderRadius: 10, border: `1.5px solid ${KAPPA.teal}66`, background: "#fff", color: KAPPA.tealDark, fontSize: 15, fontWeight: 600, cursor: "pointer", fontFamily: FONT },
  dictateOn: { background: "#FEF3F2", border: "1.5px solid #F3C6C1", color: "#B42318" },
  noteEditBtns: { display: "flex", alignItems: "center", gap: 8, marginTop: 8 },
  noteGhostBtn: { background: "transparent", border: "none", color: KAPPA.graphite, fontSize: 14, fontWeight: 600, cursor: "pointer", fontFamily: FONT, padding: "6px 4px" },
  contactBtn: { flex: 1, display: "flex", alignItems: "center", justifyContent: "center", gap: 8, padding: "9px 10px", borderRadius: 10, background: KAPPA.tealSoft, color: KAPPA.tealDark, textDecoration: "none", fontSize: 15, fontWeight: 600, direction: "ltr", minHeight: 44 },
  detailGrid: { display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: "16px 18px", background: "transparent", marginBottom: 4},
  detail: { padding: 0, minWidth: 0 },
  detailLabel: { fontSize: 14, color: KAPPA.sub, marginBottom: 4, fontWeight: 500 },
  detailValue: { fontSize: 16, fontWeight: 700, fontVariantNumeric: "tabular-nums", overflowWrap: "anywhere", color: KAPPA.ink },
  summaryLabel: { fontSize: 14, color: KAPPA.sub, fontWeight: 600, marginBottom: 7 },
  summaryText: { fontSize: 14, color: KAPPA.graphite, lineHeight: 1.7, margin: "0 0 12px", whiteSpace: "pre-wrap" },
  meetingLinkOpen: { display: "inline-flex", alignItems: "center", gap: 6, fontSize: 14, fontWeight: 700, color: KAPPA.tealDark, textDecoration: "none", margin: "-4px 0 14px" },
  marketingRow: { display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 },
  marketingCell: { flex: "1 1 210px", minWidth: 0, marginTop: 0 },
  waPreview: { marginTop: 12, padding: "12px 14px", borderRadius: 12, background: "#F1F8F4", border: "1px solid #CFE6DA", color: KAPPA.ink, fontSize: 15, lineHeight: 1.55, maxHeight: "38vh", overflowY: "auto", overflowWrap: "anywhere" },
  waPreviewLink: { display: "block", textAlign: "right", color: KAPPA.tealDark, fontSize: 14 },
  waOpen: { textDecoration: "none", boxSizing: "border-box" },
  marketingBtn: { width: "100%", display: "flex", alignItems: "center", justifyContent: "center", gap: 7, padding: "8px 8px", borderRadius: 10, background: "#fff", color: KAPPA.tealDark, border: `1.5px solid ${KAPPA.teal}66`, fontSize: 15, fontWeight: 700, fontFamily: FONT, minHeight: 42 },
  marketingBtnSent: { background: "#F3FBF7", color: "#047857", border: "1.5px solid #BBE5D3" },
  aiSummaryResult: { background: "#F8FAFC", borderRadius: 10, padding: "12px 14px", border: `1px solid ${KAPPA.teal}33`, margin: "0 0 14px" },
  journeyPromo: { background: `linear-gradient(135deg, ${KAPPA.tealSoft}, #F0FBFC)`, borderRadius: 14, padding: "15px 16px", marginBottom: 0, border: `1px solid ${KAPPA.teal}22`, marginTop: 16 },
  promoHead: { display: "flex", alignItems: "center", gap: 7, fontSize: 15, fontWeight: 700, color: KAPPA.tealDark, marginBottom: 12, justifyContent: "space-between", flexWrap: "wrap" },
  dangerZone: { marginTop: 10, paddingTop: 16, borderTop: "1px solid #F1F5F9", display: "flex", justifyContent: "flex-start" },
  binRow: { display: "flex", alignItems: "center", gap: 12, padding: "13px 2px", borderBottom: "1px solid #F8FAFC" },
  binName: { fontSize: 14.5, fontWeight: 700, color: KAPPA.ink, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  binMeta: { fontSize: 14, color: KAPPA.sub, marginTop: 3 },
  binReason: { fontSize: 14, color: KAPPA.sub, marginTop: 2 },
  restoreBtn: { display: "inline-flex", alignItems: "center", gap: 6, background: KAPPA.tealSoft, color: KAPPA.tealDark, border: `1px solid ${KAPPA.teal}55`, borderRadius: 9, padding: "8px 14px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, flexShrink: 0 },
  deleteBtn: { display: "inline-flex", alignItems: "center", gap: 7, background: "#FEF2F2", color: "#B42318", border: "1px solid #FECACA", borderRadius: 9, padding: "9px 16px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT },
  // All seven stages on one row: equal-width buttons, a two-word label wraps
  // inside its button instead of pushing the row onto a second line.
  switchBtns: { display: "flex", gap: 5 },
  switchBtn: { flex: "1 1 0", minWidth: 0, minHeight: 46, display: "flex", alignItems: "center", justifyContent: "center", textAlign: "center", lineHeight: 1.25, border: "2px solid transparent", borderRadius: 9, padding: "6px 4px", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT, transition: "all .15s" },
  centerState: { display: "flex", flexDirection: "column", alignItems: "center", gap: 14, padding: "70px 20px", textAlign: "center" },
  stateText: { fontSize: 14, color: KAPPA.sub, maxWidth: 340, lineHeight: 1.6 },
  retryBtn: { border: "none", borderRadius: 9, padding: "10px 20px", background: KAPPA.action, color: "#fff", fontSize: 14, fontWeight: 700, cursor: "pointer", fontFamily: FONT },
  field: { marginBottom: 14, flex: "1 1 160px", minWidth: 0 },
  fieldRow: { display: "flex", gap: 12, flexWrap: "wrap" },
  fieldLabel: { display: "block", fontSize: 14, fontWeight: 600, color: KAPPA.graphite, marginBottom: 6 },
  input: { width: "100%", padding: "11px 13px", borderRadius: 9, border: "1.5px solid #E2E8F0", fontSize: 16, fontFamily: FONT, color: KAPPA.ink, background: "#fff", transition: "all .15s" },
  saveBtn: { width: "100%", padding: "13px", borderRadius: 11, background: KAPPA.action, color: "#fff", border: "none", fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, marginTop: 6 },
  cancelBtn: { padding: "13px 20px", borderRadius: 11, background: "#F1F5F9", color: KAPPA.graphite, border: "none", fontSize: 15, fontWeight: 700, cursor: "pointer", fontFamily: FONT, marginTop: 6 },
  toast: { position: "fixed", bottom: 24, left: "50%", transform: "translateX(-50%)", color: "#fff", padding: "12px 20px", borderRadius: 11, fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", gap: 8, zIndex: 300, boxShadow: "0 8px 24px rgba(0,0,0,0.2)", animation: "toastIn .2s ease", maxWidth: "min(560px, calc(100vw - 28px))", width: "max-content", lineHeight: 1.45, direction: "rtl" },
  // ---- shared pieces ----
  pageHeadRow: { display: "flex", alignItems: "flex-end", justifyContent: "space-between", gap: 14, flexWrap: "wrap", marginBottom: 22 },
  block: { marginBottom: 20 },
  blockHead: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, marginBottom: 8 },
  blockTitle: { fontSize: 17, fontWeight: 700, color: KAPPA.ink, margin: "0 0 10px" },
  quietLink: { background: "none", border: "none", padding: "6px 2px", color: KAPPA.sub, fontSize: 14, fontWeight: 600, fontFamily: FONT, cursor: "pointer", textDecoration: "underline", textUnderlineOffset: 3 },
  mainBtn: { display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 8, minHeight: 46, padding: "10px 20px", borderRadius: 11, border: "none", background: KAPPA.action, color: "#fff", fontSize: 16, fontWeight: 700, fontFamily: FONT, cursor: "pointer", lineHeight: 1.3 },
  mainBtnOff: { background: "#E2E8F0", color: KAPPA.sub, cursor: "not-allowed" },
  sideBtn: { display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 8, minHeight: 46, padding: "10px 20px", borderRadius: 11, border: `1.5px solid ${KAPPA.action}`, background: "#fff", color: KAPPA.action, fontSize: 16, fontWeight: 700, fontFamily: FONT, cursor: "pointer", lineHeight: 1.3 },
  smallMain: { minHeight: 40, padding: "7px 18px", fontSize: 15, marginTop: 8 },
  stageChip: { display: "inline-block", fontSize: 14, fontWeight: 700, padding: "4px 12px", borderRadius: 20, whiteSpace: "nowrap", flexShrink: 0 },
  saveFailed: { display: "flex", alignItems: "center", gap: 7, color: "#B42318", fontSize: 14, fontWeight: 600, marginTop: 8 },
  tabBtnOn: { color: KAPPA.tealDark, borderBottomColor: KAPPA.action, fontWeight: 800 },
  // ---- windows ----
  dialogBack: { position: "fixed", inset: 0, background: "rgba(20,25,32,0.5)", display: "grid", placeItems: "center", zIndex: 120, padding: 14, direction: "rtl" },
  dialogBox: { width: "100%", maxWidth: 430, maxHeight: "calc(100dvh - 28px)", overflowY: "auto", background: "#fff", borderRadius: 18, padding: "20px 22px 18px", boxShadow: "0 20px 60px rgba(0,0,0,0.25)", outline: "none", textAlign: "right" },
  dialogHead: { display: "flex", alignItems: "flex-start", gap: 12, marginBottom: 16 },
  dialogTitle: { fontSize: 21, fontWeight: 800, color: KAPPA.ink, margin: 0, lineHeight: 1.3 },
  dialogSub: { fontSize: 15, color: KAPPA.sub, marginTop: 3, lineHeight: 1.5 },
  dialogX: { width: 38, height: 38, borderRadius: 10, border: "none", background: "#F1F4F8", color: KAPPA.graphite, display: "grid", placeItems: "center", cursor: "pointer", flexShrink: 0 },
  dialogText: { fontSize: 16, lineHeight: 1.6, color: KAPPA.graphite, margin: "0 0 14px" },
  dialogLabel: { display: "block", fontSize: 15, fontWeight: 600, color: KAPPA.sub, margin: "16px 0 7px" },
  dialogNote: { fontSize: 14, color: KAPPA.sub, lineHeight: 1.55, marginTop: 9 },
  dialogBtns: { display: "flex", flexDirection: "column", gap: 10, marginTop: 18 },
  checkRow: { display: "flex", alignItems: "center", gap: 12, padding: "12px 0", borderBottom: "1px solid #EEF2F6", marginBottom: 8 },
  checkDot: { width: 28, height: 28, borderRadius: "50%", background: "#E6F6EE", color: "#047857", display: "grid", placeItems: "center", flexShrink: 0 },
  checkDotBad: { background: "#FDECEA", color: "#B42318" },
  checkLabel: { fontSize: 15, color: KAPPA.sub, width: 62, flexShrink: 0 },
  checkValue: { flex: 1, minWidth: 0, fontSize: 16, fontWeight: 700, color: KAPPA.ink, overflowWrap: "anywhere" },
  segRow: { display: "flex", gap: 4, background: "#EEF2F6", borderRadius: 12, padding: 4 },
  segBtn: { flex: 1, minHeight: 42, border: "none", borderRadius: 9, background: "transparent", color: KAPPA.sub, fontSize: 16, fontWeight: 600, fontFamily: FONT, cursor: "pointer" },
  segBtnOn: { background: KAPPA.action, color: "#fff", fontWeight: 700 },
  pillRow: { display: "flex", flexWrap: "wrap", gap: 8 },
  pill: { minHeight: 40, padding: "7px 15px", borderRadius: 22, border: "1.5px solid #CBD5E1", background: "#fff", color: KAPPA.ink, fontSize: 15, fontWeight: 600, fontFamily: FONT, cursor: "pointer" },
  pillOn: { background: KAPPA.action, borderColor: KAPPA.action, color: "#fff" },
  reasonGrid: { display: "flex", flexWrap: "wrap", gap: 8 },
  reasonPick: { minHeight: 40, padding: "7px 14px", borderRadius: 10, border: "1.5px solid #CBD5E1", background: "#fff", color: KAPPA.ink, fontSize: 15, fontWeight: 600, fontFamily: FONT, cursor: "pointer" },
  leaveRow: { display: "flex", alignItems: "center", justifyContent: "center", gap: 10, marginTop: 12, fontSize: 14, fontWeight: 600, color: KAPPA.ink, flexWrap: "wrap" },
  linkDanger: { background: "none", border: "none", padding: 4, color: "#B42318", fontSize: 14, fontWeight: 700, fontFamily: FONT, cursor: "pointer", textDecoration: "underline", textUnderlineOffset: 3 },
  // ---- search ----
  searchPanel: { position: "absolute", top: "calc(100% + 8px)", right: 0, left: 0, zIndex: 95, background: "#fff", borderRadius: 13, border: "1px solid #E2E8F0", boxShadow: "0 14px 36px rgba(0,0,0,0.16)", overflow: "hidden", maxHeight: "70vh", overflowY: "auto" },
  searchRow: { width: "100%", display: "flex", alignItems: "center", gap: 12, padding: "11px 15px", border: "none", borderBottom: "1px solid #F1F5F9", background: "#fff", cursor: "pointer", fontFamily: FONT, textAlign: "right" },
  searchName: { display: "block", fontSize: 16, fontWeight: 700, color: KAPPA.ink },
  searchMeta: { display: "block", fontSize: 14, color: KAPPA.sub, marginTop: 2, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  searchEmpty: { padding: "14px 16px", fontSize: 15, color: KAPPA.sub },
  dueBadgePart: { fontVariantNumeric: "tabular-nums", color: KAPPA.tealDark },
  dueBadgeLate: { color: "#B42318" },
  // ---- what has to be done ----
  workHead: { display: "flex", alignItems: "center", gap: 9, fontSize: 19, fontWeight: 800, margin: "0 0 10px" },
  workCount: { fontSize: 14, fontWeight: 700, color: KAPPA.sub, background: "#E9EDF2", borderRadius: 20, padding: "2px 10px" },
  workList: { display: "flex", flexDirection: "column", gap: 10 },
  workEmpty: { background: "#fff", borderRadius: 14, padding: "18px 20px", fontSize: 15, color: KAPPA.sub, boxShadow: "0 1px 3px rgba(0,0,0,0.05)" },
  workRow: { background: "#fff", borderRadius: 14, padding: "15px 18px", boxShadow: "0 1px 3px rgba(0,0,0,0.05)" },
  workTop: { display: "flex", alignItems: "center", gap: 10, minWidth: 0 },
  workName: { background: "none", border: "none", padding: 0, fontFamily: FONT, fontSize: 18, fontWeight: 700, color: KAPPA.ink, cursor: "pointer", textAlign: "right", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" },
  workChip: { fontSize: 14, fontWeight: 700, borderRadius: 20, padding: "3px 12px", background: "#EEF2F6", color: KAPPA.graphite, whiteSpace: "nowrap", flexShrink: 0 },
  workChipLate: { background: "#FDECEA", color: "#B42318" },
  workChipToday: { background: KAPPA.tealSoft, color: KAPPA.tealDark },
  workMeta: { fontSize: 15, color: KAPPA.sub, marginTop: 4, lineHeight: 1.5 },
  workNote: { fontSize: 14, color: KAPPA.sub, marginTop: 3, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  workBtns: { display: "flex", alignItems: "stretch", gap: 8, flexShrink: 0 },
  workBtn: { display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 7, minHeight: 42, padding: "8px 14px", borderRadius: 10, border: "1.5px solid #CBD5E1", background: "#fff", color: KAPPA.ink, fontSize: 15, fontWeight: 600, fontFamily: FONT, cursor: "pointer", textDecoration: "none", whiteSpace: "nowrap" },
  workDo: { background: KAPPA.action, borderColor: KAPPA.action, color: "#fff", fontWeight: 700 },
  workSnooze: { color: KAPPA.sub },
  barRowBtn: { width: "100%", display: "flex", alignItems: "center", gap: 14, padding: "11px 22px", border: "none", background: "transparent", cursor: "pointer", fontFamily: FONT, textAlign: "right" },
  // ---- board and list ----
  iconAct: { width: 36, height: 36, borderRadius: 9, border: "1px solid #D8E0E8", background: "#fff", color: KAPPA.tealDark, display: "inline-grid", placeItems: "center", cursor: "pointer", padding: 0, flexShrink: 0, textDecoration: "none" },
  cardActs: { display: "flex", gap: 7, marginTop: 10 },
  leadTagBad: { background: "#FEF2F2", color: "#B91C1C" },
  doneBar: { width: "100%", display: "flex", alignItems: "center", gap: 8, padding: "14px 16px", border: "none", borderTop: "1px solid #E8EDF2", background: "#F8FAFC", color: KAPPA.sub, fontSize: 15, fontWeight: 700, fontFamily: FONT, cursor: "pointer" },
  mList: { background: "#fff", borderRadius: 14, boxShadow: "0 1px 3px rgba(0,0,0,0.05)", overflow: "hidden", marginTop: 14 },
  mRow: { display: "flex", alignItems: "center", gap: 8, padding: "10px 12px", borderBottom: "1px solid #EEF2F6" },
  mRowMain: { flex: 1, minWidth: 0, background: "none", border: "none", padding: "2px 0", fontFamily: FONT, textAlign: "right", cursor: "pointer" },
  mRowName: { display: "block", fontSize: 17, fontWeight: 700, color: KAPPA.ink },
  mRowMeta: { display: "flex", alignItems: "center", flexWrap: "wrap", gap: "4px 9px", marginTop: 5, fontSize: 14, color: KAPPA.sub },
  // ---- lead card ----
  cardTop: { paddingBottom: 18, marginBottom: 18, borderBottom: "1px solid #EEF2F6" },
  nextRow: { display: "flex", alignItems: "center", gap: 14, marginTop: 14, background: "#F8FAFC", borderRadius: 12, padding: "12px 15px" },
  nextWhen: { fontSize: 14, fontWeight: 600, color: "inherit", opacity: 0.85 },
  stagePickWrap: { position: "relative", display: "flex", border: "1.5px solid", borderRadius: 11 },
  stagePick: { appearance: "none", WebkitAppearance: "none", width: "100%", minHeight: 46, border: "none", background: "transparent", fontFamily: FONT, fontSize: 17, fontWeight: 700, padding: "8px 14px 8px 40px", cursor: "pointer" },
  stagePickArrow: { position: "absolute", left: 13, top: "50%", transform: "translateY(-50%)", pointerEvents: "none" },
  fold: { borderTop: "1px solid #EEF2F6" },
  foldHead: { width: "100%", display: "flex", alignItems: "center", gap: 10, minHeight: 54, padding: "8px 0", background: "none", border: "none", fontFamily: FONT, textAlign: "right", cursor: "pointer" },
  foldTitle: { fontSize: 17, fontWeight: 700, color: KAPPA.ink, whiteSpace: "nowrap" },
  foldSummary: { fontSize: 14, color: KAPPA.sub, minWidth: 0, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  foldBody: { padding: "2px 0 18px" },
  timeInput: { fontFamily: FONT, fontSize: 15, fontWeight: 700, padding: "3px 6px", margin: "-4px -6px", border: "1px solid transparent", borderRadius: 7, color: KAPPA.ink, background: "transparent", maxWidth: 130 },
  referBtn: { display: "inline-flex", alignItems: "center", gap: 8, marginTop: 12, minHeight: 42, padding: "8px 15px", borderRadius: 10, border: `1.5px solid ${KAPPA.teal}88`, background: KAPPA.tealSoft, color: KAPPA.tealDark, fontSize: 15, fontWeight: 700, fontFamily: FONT, cursor: "pointer" },
  feeRow: { display: "flex", gap: 5, flexWrap: "wrap" },
  feeBtn: { minHeight: 34, padding: "4px 12px", borderRadius: 8, border: "1.5px solid #CBD5E1", background: "#fff", color: KAPPA.graphite, fontSize: 14, fontWeight: 600, fontFamily: FONT, cursor: "pointer", whiteSpace: "nowrap" },
  feeBtnOn: { background: KAPPA.action, borderColor: KAPPA.action, color: "#fff" },
  addTaskBox: { background: "#F8FAFC", borderRadius: 12, padding: 14, margin: "8px 0" },
  typeRow: { display: "flex", alignItems: "center", gap: 12, padding: "10px 26px", borderTop: "1px solid #F1F5F9" },
  lockedNote: { display: "inline-flex", alignItems: "center", gap: 6, fontSize: 14, color: KAPPA.sub },
  dupLink: { width: "100%", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginTop: 7, padding: "9px 12px", borderRadius: 9, border: "1px solid #FCD34D", background: "#fff", color: "#7C2D12", fontSize: 15, fontWeight: 600, fontFamily: FONT, textAlign: "right", cursor: "pointer" },
  moreBtn: { display: "flex", alignItems: "center", gap: 7, width: "100%", padding: "10px 0", marginBottom: 8, background: "none", border: "none", color: KAPPA.tealDark, fontSize: 15, fontWeight: 700, fontFamily: FONT, cursor: "pointer", textAlign: "right" },
  // ---- journey ----
  journeyNow: { display: "flex", alignItems: "center", gap: 16, marginTop: 18, paddingTop: 16, borderTop: "1px solid #EEF2F6" },
  journeyWait: { fontSize: 17, fontWeight: 700, color: KAPPA.ink, lineHeight: 1.4 },
  journeyDays: { fontSize: 15, color: KAPPA.sub, marginTop: 2 },
  journeyBtns: { display: "flex", alignItems: "center", gap: 12, flexShrink: 0 },
  journeyBtn: { minHeight: 44, fontSize: 15 },
  jDotSmall: { width: 28, height: 28, fontSize: 14 },
  jNow: { fontSize: 15, color: KAPPA.ink, marginTop: 10 },
  // ---- phone ----
  moreBack: { position: "fixed", inset: 0, zIndex: 89, background: "rgba(20,25,32,0.45)", display: "flex", alignItems: "flex-end" },
  moreSheet: { width: "100%", background: "#fff", borderRadius: "18px 18px 0 0", padding: "12px 12px calc(76px + env(safe-area-inset-bottom))", boxShadow: "0 -10px 30px rgba(0,0,0,0.18)" },
  moreItem: { width: "100%", display: "flex", alignItems: "center", gap: 14, minHeight: 52, padding: "8px 14px", border: "none", borderRadius: 11, background: "transparent", color: KAPPA.ink, fontSize: 17, fontWeight: 600, fontFamily: FONT, cursor: "pointer", textAlign: "right" },
  moreItemOn: { background: KAPPA.tealSoft, color: KAPPA.tealDark },
  toastMobile: { bottom: "calc(78px + env(safe-area-inset-bottom))", width: "calc(100vw - 28px)", maxWidth: "none" },
};
