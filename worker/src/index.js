var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.js
var ALLOWED_ORIGINS = [
  "https://nitrosportsacademy.com",
  "https://www.nitrosportsacademy.com"
];
var _currentRequestOrigin = null;
function corsHeaders() {
  const allowed = ALLOWED_ORIGINS.includes(_currentRequestOrigin) ? _currentRequestOrigin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
  };
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders(), "Content-Type": "application/json" }
  });
}
__name(json, "json");
function err(message, status = 400) {
  return json({ error: message }, status);
}
__name(err, "err");

var MEMBERSHIP_JOIN = `
  LEFT JOIN memberships m ON (
    m.id = (
      SELECT id FROM memberships
      WHERE (client_id = c.id OR household_id = c.household_id)
      ORDER BY (status = 'active') DESC, created_at DESC LIMIT 1
    )
  )
`;
async function signJWT(payload, secret) {
  const header = btoa(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = btoa(JSON.stringify(payload));
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  return `${data}.${sigB64}`;
}
__name(signJWT, "signJWT");
async function verifyJWT(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const data = `${parts[0]}.${parts[1]}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const sigBytes = Uint8Array.from(
    atob(parts[2].replace(/-/g, "+").replace(/_/g, "/")),
    (c) => c.charCodeAt(0)
  );
  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(data));
  if (!valid) return null;
  const payload = JSON.parse(atob(parts[1]));
  if (payload.exp && Date.now() / 1e3 > payload.exp) return null;
  return payload;
}
__name(verifyJWT, "verifyJWT");
async function requireAuth(request, env) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  return verifyJWT(auth.slice(7), env.JWT_SECRET);
}
async function requireCoachAuth(request, env) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("PIN ") && env.COACH_PIN && auth.slice(4) === env.COACH_PIN) return { coach: true };
  return requireAuth(request, env);
}
__name(requireAuth, "requireAuth");
function todayCT() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'America/Chicago' });
}
function nextMonthCT() {
  const d = new Date(new Date().toLocaleDateString('en-CA', { timeZone: 'America/Chicago' }));
  d.setMonth(d.getMonth() + 1);
  return d.toISOString().slice(0, 10);
}
function uuid() {
  return crypto.randomUUID();
}
__name(uuid, "uuid");
async function assertAccessCodeAvailable(code, env, excludeClientId) {
  const existing = await env.DB.prepare("SELECT id FROM clients WHERE access_code = ?").bind(code).first();
  if (existing && existing.id !== excludeClientId) throw new Error("That access code is already in use by another client");
}
__name(assertAccessCodeAvailable, "assertAccessCodeAvailable");
var MEMBERSHIP_PRICES = { individual: 395, family_2: 595, family_3plus: 645, monthly: 40, "monthly-family": 60 };
var MEMBERSHIP_TYPE_LABEL = { individual: "Individual", family_2: "Family (2 siblings)", family_3plus: "Family (3+ siblings)", monthly: "Monthly", "monthly-family": "Monthly Family" };

function computeMembershipDue(m) {
  if (!m || !m.renewal_date || m.status !== "active") return 0;
  if (m.square_subscription_id) return 0; // Square handles monthly billing automatically
  const price = m.custom_price ?? MEMBERSHIP_PRICES[m.type] ?? 0;
  const dueFrom = new Date(m.renewal_date);
  dueFrom.setMonth(dueFrom.getMonth() - 1);
  return new Date() >= dueFrom ? price : 0;
}
var GUEST_CAGE_PRICES = { 30: 30, 60: 50 };
function normalizePhone(p) {
  return (p ?? "").replace(/\D/g, "").replace(/^1(\d{10})$/, "$1");
}
__name(normalizePhone, "normalizePhone");

// ── Twilio SMS ────────────────────────────────────────────────────────────────
async function sendSMS(env, to, body) {
  const sid  = env.TWILIO_ACCOUNT_SID;
  const auth = env.TWILIO_AUTH_TOKEN;
  const from = env.TWILIO_PHONE_NUMBER;
  if (!sid || !auth || !from) {
    console.error("SMS skipped: missing Twilio env vars", { sid: !!sid, auth: !!auth, from: !!from });
    return;
  }
  const toNorm = normalizePhone(to);
  if (!toNorm || toNorm.length !== 10) {
    console.error("SMS skipped: invalid phone number", to, "->", toNorm);
    return;
  }
  const url = `https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Authorization": "Basic " + btoa(`${sid}:${auth}`),
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ To: `+1${toNorm}`, From: from, Body: body }).toString(),
  });
  if (!res.ok) {
    const text = await res.text();
    console.error("SMS Twilio error", res.status, text);
  } else {
    console.log("SMS sent to", toNorm);
  }
}
__name(sendSMS, "sendSMS");
// ─────────────────────────────────────────────────────────────────────────────

async function isActiveMember(email, phone, env) {
  const e = (email ?? "").trim().toLowerCase();
  const p = normalizePhone(phone);
  if (!e && !p) return false;
  let candidates = [];
  if (e) {
    const { results } = await env.DB.prepare(`SELECT c.id, c.phone, m.status FROM clients c ${MEMBERSHIP_JOIN} WHERE trim(lower(c.email)) = ?`).bind(e).all();
    candidates = results;
  }
  if (!candidates.length && p) {
    const { results } = await env.DB.prepare(`SELECT c.id, c.phone, m.status FROM clients c ${MEMBERSHIP_JOIN}`).all();
    candidates = results.filter((c) => normalizePhone(c.phone) === p);
  }
  return candidates.some((c) => c.status === "active");
}
async function getClientId(email, phone, env) {
  const e = (email ?? "").trim().toLowerCase();
  const p = normalizePhone(phone);
  if (!e && !p) return null;
  if (e) {
    const row = await env.DB.prepare(`SELECT c.id, m.status FROM clients c ${MEMBERSHIP_JOIN} WHERE trim(lower(c.email)) = ?`).bind(e).first();
    if (row?.status === "active") return row.id;
  }
  if (p) {
    const { results } = await env.DB.prepare(`SELECT c.id, c.phone, m.status FROM clients c ${MEMBERSHIP_JOIN}`).all();
    const match = results.filter((c) => normalizePhone(c.phone) === p).find((c) => c.status === "active");
    if (match) return match.id;
  }
  return null;
}
__name(isActiveMember, "isActiveMember");
async function hasSignedWaiver(email, env) {
  const e = (email ?? "").trim().toLowerCase();
  if (!e) return false;
  const row = await env.DB.prepare("SELECT id FROM waivers WHERE lower(guardian_email) = ? ORDER BY signed_at DESC LIMIT 1").bind(e).first();
  return !!row;
}
__name(hasSignedWaiver, "hasSignedWaiver");
async function upsertGuestLead(b, env) {
  const email = (b.player_email ?? "").trim().toLowerCase();
  if (!email) return;
  const existing = await env.DB.prepare("SELECT id FROM clients WHERE lower(email) = ?").bind(email).first();
  if (existing) return;
  const nameParts = b.player_name.trim().split(/\s+/);
  await env.DB.prepare(`
    INSERT INTO clients (id, first_name, last_name, email, phone, lead_status, inquiry_type)
    VALUES (?, ?, ?, ?, ?, 'lead', 'guest_cage_booking')
  `).bind(
    uuid(),
    nameParts[0] ?? b.player_name.trim(),
    nameParts.slice(1).join(" ") || "",
    email,
    b.player_phone?.trim() || null
  ).run();
}
__name(upsertGuestLead, "upsertGuestLead");
function isTestMode(env) {
  return env.SQUARE_ENV !== "production";
}
__name(isTestMode, "isTestMode");
function squareBase(env) {
  return isTestMode(env) ? "https://connect.squareupsandbox.com" : "https://connect.squareup.com";
}
__name(squareBase, "squareBase");
function squareToken(env) {
  return isTestMode(env) ? (env.SQUARE_SANDBOX_TOKEN ?? env.SQUARE_ACCESS_TOKEN) : env.SQUARE_ACCESS_TOKEN;
}
__name(squareToken, "squareToken");
function squareLocationId(env) {
  return isTestMode(env) ? (env.SQUARE_SANDBOX_LOCATION_ID ?? env.SQUARE_LOCATION_ID) : env.SQUARE_LOCATION_ID;
}
__name(squareLocationId, "squareLocationId");
async function createSquarePaymentLink(bookingId, booking, price, duration, env) {
  const cageLabel = CAGE_LABEL[booking.cage] ?? booking.cage;
  const res = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${squareToken(env)}`,
      "Content-Type": "application/json",
      "Square-Version": "2024-01-18"
    },
    body: JSON.stringify({
      idempotency_key: uuid(),
      quick_pay: {
        name: `${cageLabel} — ${duration} min (${booking.date} ${booking.time})`,
        price_money: { amount: Math.round(price * 100), currency: "USD" },
        location_id: squareLocationId(env)
      },
      checkout_options: {
        redirect_url: `https://nitrosportsacademy.com/schedule.html?payment=success&booking=${bookingId}`
      },
      pre_populated_data: booking.player_email ? { buyer_email: booking.player_email } : void 0
    })
  });
  if (!res.ok) throw new Error(`Square payment link error ${res.status}: ${await res.text()}`);
  const data = await res.json();
  return { url: data.payment_link.url, orderId: data.payment_link.order_id };
}
__name(createSquarePaymentLink, "createSquarePaymentLink");
async function createMembershipPaymentLink(membershipId, planLabel, price, email, env, opts = {}) {
  const prePopulated = {};
  if (email) prePopulated.buyer_email = email;
  if (opts.phone) prePopulated.buyer_phone_number = opts.phone.replace(/\D/g, "").replace(/^(\d{10})$/, "+1$1").replace(/^(\d{11})$/, "+$1");
  const res = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${squareToken(env)}`,
      "Content-Type": "application/json",
      "Square-Version": "2024-01-18"
    },
    body: JSON.stringify({
      idempotency_key: uuid(),
      quick_pay: {
        name: opts.productName ?? `Nitro Sports Academy Membership — ${planLabel}`,
        price_money: { amount: Math.round(price * 100), currency: "USD" },
        location_id: squareLocationId(env)
      },
      checkout_options: {
        redirect_url: `https://nitrosportsacademy.com/membership-signup.html?payment=success&membership=${membershipId}`
      },
      pre_populated_data: Object.keys(prePopulated).length ? prePopulated : void 0
    })
  });
  if (!res.ok) throw new Error(`Square payment link error ${res.status}: ${await res.text()}`);
  const data = await res.json();
  return { url: data.payment_link.url, orderId: data.payment_link.order_id };
}
__name(createMembershipPaymentLink, "createMembershipPaymentLink");

async function getOrCreateMonthlyPlanVariationId(env) {
  const cached = await env.DB.prepare("SELECT value FROM settings WHERE key='square_monthly_plan_variation_id'").first();
  if (cached) return cached.value;
  const res = await fetch(`${squareBase(env)}/v2/catalog/object`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
    body: JSON.stringify({
      idempotency_key: "nitro-monthly-plan-v1",
      object: {
        type: "SUBSCRIPTION_PLAN",
        id: "#nitro-monthly-plan",
        subscription_plan_data: {
          name: "Nitro Sports Academy Monthly",
          subscription_plan_variations: [{
            type: "SUBSCRIPTION_PLAN_VARIATION",
            id: "#nitro-monthly-variation",
            subscription_plan_variation_data: {
              name: "Monthly $40",
              phases: [{ cadence: "MONTHLY", pricing: { type: "STATIC", price_money: { amount: 4000, currency: "USD" } } }]
            }
          }]
        }
      }
    })
  });
  if (!res.ok) throw new Error(`Square plan create error ${res.status}: ${await res.text()}`);
  const data = await res.json();
  const variationId = data.id_mappings?.find(m => m.client_object_id === "#nitro-monthly-variation")?.object_id;
  if (!variationId) throw new Error("Could not determine plan variation ID from Square response");
  await env.DB.prepare("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)").bind("square_monthly_plan_variation_id", variationId).run();
  return variationId;
}

async function getOrCreateFamilyMonthlyPlanVariationId(env) {
  const cached = await env.DB.prepare("SELECT value FROM settings WHERE key='square_monthly_family_plan_variation_id'").first();
  if (cached) return cached.value;
  const res = await fetch(`${squareBase(env)}/v2/catalog/object`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
    body: JSON.stringify({
      idempotency_key: "nitro-monthly-family-plan-v1",
      object: {
        type: "SUBSCRIPTION_PLAN",
        id: "#nitro-monthly-family-plan",
        subscription_plan_data: {
          name: "Nitro Sports Academy Monthly Family",
          subscription_plan_variations: [{
            type: "SUBSCRIPTION_PLAN_VARIATION",
            id: "#nitro-monthly-family-variation",
            subscription_plan_variation_data: {
              name: "Monthly Family $60",
              phases: [{ cadence: "MONTHLY", pricing: { type: "STATIC", price_money: { amount: 6000, currency: "USD" } } }]
            }
          }]
        }
      }
    })
  });
  if (!res.ok) throw new Error(`Square family plan create error ${res.status}: ${await res.text()}`);
  const data = await res.json();
  const variationId = data.id_mappings?.find(m => m.client_object_id === "#nitro-monthly-family-variation")?.object_id;
  if (!variationId) throw new Error("Could not determine family plan variation ID from Square response");
  await env.DB.prepare("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)").bind("square_monthly_family_plan_variation_id", variationId).run();
  return variationId;
}

async function createSquareCustomer(first_name, last_name, email, phone, env) {
  const res = await fetch(`${squareBase(env)}/v2/customers`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
    body: JSON.stringify({ idempotency_key: uuid(), given_name: first_name, family_name: last_name, email_address: email, phone_number: phone ?? undefined })
  });
  if (!res.ok) throw new Error(`Square customer error ${res.status}: ${await res.text()}`);
  return (await res.json()).customer.id;
}

async function createSquareCardOnFile(customerId, sourceId, verificationToken, env) {
  const body = { idempotency_key: uuid(), source_id: sourceId, card: { customer_id: customerId } };
  if (verificationToken) body.verification_token = verificationToken;
  const endpoint = `${squareBase(env)}/v2/cards`;
  console.log("Cards API endpoint:", endpoint);
  console.log("source_id prefix:", (sourceId ?? "null").slice(0, 30));
  console.log("has verification_token:", !!verificationToken);
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Square card error ${res.status} [env:${env.SQUARE_ENV ?? "unset"}, app:${(env.SQUARE_APP_ID ?? "unset").slice(0, 15)}, src:${(sourceId ?? "").slice(0, 20)}]: ${errText}`);
  }
  return (await res.json()).card.id;
}

async function createSquareSubscription(customerId, cardId, planVariationId, env) {
  const res = await fetch(`${squareBase(env)}/v2/subscriptions`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
    body: JSON.stringify({
      idempotency_key: uuid(),
      location_id: squareLocationId(env),
      plan_variation_id: planVariationId,
      customer_id: customerId,
      card_id: cardId,
      start_date: todayCT()
    })
  });
  if (!res.ok) throw new Error(`Square subscription error ${res.status}: ${await res.text()}`);
  return (await res.json()).subscription.id;
}

async function sendMembershipActiveNotification(client, membership, env, kids = []) {
  const typeLabel = MEMBERSHIP_TYPE_LABEL[membership.type] ?? membership.type;
  const isMonthly = membership.type === "monthly" || membership.type === "monthly-family";
  const price = membership.amount_paid ?? MEMBERSHIP_PRICES[membership.type] ?? 0;
  const priceDisplay = isMonthly ? `$${price}/mo` : `$${price}`;
  const kidsRows = kids.filter(k => k?.first_name).map(k =>
    `<tr><td style="color:#9AA0B4;padding:6px 0;border-bottom:1px solid #2B3558;padding-left:16px">↳ ${k.first_name} ${k.last_name ?? ""}</td><td style="color:#9AA0B4;font-size:12px;text-align:right;padding:6px 0;border-bottom:1px solid #2B3558">family member</td></tr>`
  ).join("");
  const adminHtml = `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:16px">
    <h2 style="color:#fff;font-size:18px;margin:0 0 20px">💰 New Membership Payment Received</h2>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Name</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${client.first_name} ${client.last_name}</td></tr>
      ${kidsRows}
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Plan</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${typeLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Amount Paid</td><td style="color:#4ADE80;font-weight:700;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${priceDisplay}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Email</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${client.email ?? "—"}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Phone</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${client.phone ?? "—"}</td></tr>
      ${client.heard_about ? `<tr><td style="color:#9AA0B4;padding:8px 0">How They Heard</td><td style="color:#fff;text-align:right;padding:8px 0">${client.heard_about}</td></tr>` : ''}
    </table>
  </div>
  <div style="background:#1E3A1E;border:1px solid #2D5A2D;border-radius:8px;padding:20px;margin-bottom:16px">
    <p style="color:#4ADE80;font-weight:700;font-size:15px;margin:0 0 6px">⚡ Action Required</p>
    <p style="color:#A7F3A7;font-size:14px;margin:0">Send <strong>${client.first_name}</strong> their facility access code so they can get in the door. Reply to their email or text them at the number above.</p>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">View this member at <a href="https://nitrosportsacademy.com/admin-dashboard.html" style="color:#3d65cc">the admin dashboard</a>.</p>
</div>
</body></html>`;
  const res1 = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
      reply_to: ["coach.pedro.tn@gmail.com"],
      to: ["coach.pedro.tn@gmail.com"],
      bcc: ["nicholas.vastano@gmail.com"],
      subject: `New Membership Payment — ${client.first_name} ${client.last_name}`,
      html: adminHtml
    })
  });
  if (!res1.ok) throw new Error(`Resend error ${res1.status}: ${await res1.text()}`);
  if (client.email) {
    const memberHtml = `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#fff;font-size:20px;margin:0 0 6px">Welcome to the Nitro Family, ${client.first_name}! 🎉</h2>
    <p style="color:#9AA0B4;font-size:14px;margin:0 0 16px">Your <strong style="color:#fff">${typeLabel}</strong> membership payment has been received and your membership is officially <strong style="color:#fff">active</strong>. We're pumped to have you training with us!</p>
    <p style="color:#9AA0B4;font-size:14px;margin:0 0 24px">The owner of Nitro Sports Academy will be reaching out to you soon with your personal facility access code — this is what gets you in the door, so keep an eye on your phone and email over the next few days.</p>
    <div style="border-top:1px solid #2B3558;padding-top:20px;margin-top:4px">
      <h3 style="color:#E8B84B;font-size:15px;margin:0 0 12px;text-transform:uppercase;letter-spacing:0.05em">📅 How to Book a Cage</h3>
      <p style="color:#9AA0B4;font-size:14px;margin:0 0 12px">As a member you can book cage time day-of through our online schedule. Here's how it works:</p>
      <ul style="color:#9AA0B4;font-size:14px;margin:0 0 16px;padding-left:20px;line-height:1.8">
        <li><strong style="color:#fff">Monday–Friday:</strong> Cage 1 opens at <strong style="color:#fff">10:00 AM</strong> · all other cages open at <strong style="color:#fff">1:00 PM</strong> (same day only)</li>
        <li><strong style="color:#fff">Saturday &amp; Sunday:</strong> Book any time during the day</li>
        <li>One <strong style="color:#fff">30-minute session</strong> per day per member</li>
        <li>Pick your cage, date, and time and you're confirmed instantly</li>
      </ul>
      <a href="https://nitrosportsacademy.com/schedule.html" style="display:inline-block;background:#2B4FA8;color:#fff;font-weight:700;font-size:14px;text-decoration:none;padding:12px 24px;border-radius:6px;letter-spacing:0.05em">Book a Cage →</a>
    </div>
    <div style="border-top:1px solid #2B3558;padding-top:20px;margin-top:20px">
      <p style="color:#9AA0B4;font-size:14px;margin:0">If you'd like a tour before your first visit, Pedro is happy to show you around the facility and walk you through the cages — just reply to this email or give him a call to set up a time.</p>
    </div>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">Questions? Reply to this email or call Pedro at <a href="tel:6158708077" style="color:#3d65cc;">(615) 870-8077</a>.</p>
  <div style="text-align:center;margin-top:24px;font-size:12px;color:#6B7189">Nitro Sports Academy &middot; nitrosportsacademy.com</div>
</div>
</body></html>`;
    const res2 = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
        reply_to: ["coach.pedro.tn@gmail.com"],
        to: [client.email],
        subject: `Welcome to Nitro Sports Academy — Membership Active`,
        html: memberHtml
      })
    });
    if (!res2.ok) throw new Error(`Resend error ${res2.status}: ${await res2.text()}`);
  }
}
__name(sendMembershipActiveNotification, "sendMembershipActiveNotification");
async function verifySquareSignature(request, rawBody, env) {
  const signature = request.headers.get("x-square-hmacsha256-signature");
  if (!signature) return false;
  const notificationUrl = `https://${request.headers.get("host") ?? "nitro-crm.nicholas-vastano.workers.dev"}/webhooks/square`;
  const sigKey = isTestMode(env) ? (env.SQUARE_SANDBOX_WEBHOOK_KEY ?? env.SQUARE_WEBHOOK_SIGNATURE_KEY) : env.SQUARE_WEBHOOK_SIGNATURE_KEY;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(sigKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(notificationUrl + rawBody));
  const expected = btoa(String.fromCharCode(...new Uint8Array(sig)));
  return expected === signature;
}
__name(verifySquareSignature, "verifySquareSignature");
async function sendGuestPaymentPendingEmail(booking, price, paymentLinkUrl, env) {
  const cageLabel = CAGE_LABEL[booking.cage] ?? booking.cage;
  const payButton = paymentLinkUrl
    ? `<div style="text-align:center;margin:0 0 20px"><a href="${paymentLinkUrl}" target="_blank" style="display:inline-block;background:#2B4FA8;color:#fff;text-decoration:none;padding:14px 32px;border-radius:6px;font-family:Arial,sans-serif;font-size:15px;font-weight:700;">Pay $${price.toFixed(2)} Now</a></div>`
    : "";
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#fff;font-size:20px;margin:0 0 6px">Almost There — Payment Required</h2>
    <p style="color:#9AA0B4;font-size:14px;margin:0 0 24px">Hi ${booking.player_name}, your spot is held below. Complete payment to confirm it.</p>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Cage</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${cageLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Date</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.date}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Time</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.time} CT</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Duration</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.duration} minutes</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Price</td><td style="color:#E8B84B;font-weight:700;text-align:right;padding:8px 0">$${price.toFixed(2)}</td></tr>
    </table>
  </div>
  ${payButton}
  <p style="color:#9AA0B4;font-size:13px;text-align:center">Your slot is held but not guaranteed until payment is received. Questions? Reply to this email or call Pedro at <a href="tel:6158708077" style="color:#3d65cc;">(615) 870-8077</a>.</p>
  <div style="text-align:center;margin-top:24px;font-size:12px;color:#6B7189">Nitro Sports Academy &middot; nitrosportsacademy.com</div>
</div>
</body></html>`;
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
      reply_to: ["coach.pedro.tn@gmail.com"],
      to: [booking.player_email],
      subject: `Payment Required — ${cageLabel} on ${booking.date} at ${booking.time}`,
      html
    })
  });
  if (!res.ok) throw new Error(`Resend error ${res.status}: ${await res.text()}`);
}
__name(sendGuestPaymentPendingEmail, "sendGuestPaymentPendingEmail");
var GCAL_CALENDARS = {
  cage_1: "53eb678c1bdbd86f297d873d2bb130aa94c2ec3a69920a97c3fa34d587bc752c@group.calendar.google.com",
  cage_2: "fef7a3537071bd19e82c757d80941a97130e42f47f8c71de5ded7496c15c62f7@group.calendar.google.com",
  cage_3: "36732814ecce1f606d188a74c37b3603ff7931260f08f6f89262cf01baa47a78@group.calendar.google.com",
  pitching_lane: "f7479cb5c3009a90d96240288139559f609e423c753188265e8cbcc8ad57dfab@group.calendar.google.com"
};
var CAGE_LABEL = { cage_1: "Cage 1", cage_2: "Cage 2", cage_3: "Cage 3", pitching_lane: "Pitching Lane" };
async function getGCalToken(env) {
  const now = Math.floor(Date.now() / 1e3);
  const b64u = /* @__PURE__ */ __name((obj) => btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, ""), "b64u");
  const toSign = `${b64u({ alg: "RS256", typ: "JWT" })}.${b64u({
    iss: env.GCAL_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/calendar",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now
  })}`;
  const pem = env.GCAL_PRIVATE_KEY.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\n/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(toSign));
  const jwt = `${toSign}.${btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")}`;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${jwt}`
  });
  const data = await res.json();
  if (!data.access_token) throw new Error(`GCal token: ${JSON.stringify(data)}`);
  return data.access_token;
}
__name(getGCalToken, "getGCalToken");
function slotStart(date, time) {
  const [t, ap] = time.split(" ");
  let [h, m] = t.split(":").map(Number);
  if (ap === "PM" && h !== 12) h += 12;
  if (ap === "AM" && h === 12) h = 0;
  return `${date}T${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:00`;
}
__name(slotStart, "slotStart");
function add30Min(date, startISO) {
  return addMinutes(date, startISO, 30);
}
__name(add30Min, "add30Min");
function addMinutes(date, startISO, minutes) {
  const h = parseInt(startISO.slice(11, 13));
  const m = parseInt(startISO.slice(14, 16));
  const totalMin = h * 60 + m + minutes;
  const endH = Math.floor(totalMin / 60) % 24;
  const endM = totalMin % 60;
  return `${date}T${String(endH).padStart(2, "0")}:${String(endM).padStart(2, "0")}:00`;
}
__name(addMinutes, "addMinutes");
function generateICS(booking, id) {
  const cageLabel = CAGE_LABEL[booking.cage] ?? booking.cage;
  const [t, ap] = booking.time.split(" ");
  let [h, m] = t.split(":").map(Number);
  if (ap === "PM" && h !== 12) h += 12;
  if (ap === "AM" && h === 12) h = 0;
  const endH = m === 30 ? h + 1 : h;
  const endM = m === 30 ? 0 : 30;
  const dateStr = booking.date.replace(/-/g, "");
  const pad = (n) => String(n).padStart(2, "0");
  const startDT = `${dateStr}T${pad(h)}${pad(m)}00`;
  const endDT   = `${dateStr}T${pad(endH)}${pad(endM)}00`;
  const stamp   = new Date().toISOString().replace(/[-:.]/g, "").slice(0, 15) + "Z";
  return [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Nitro Sports Academy//Schedule//EN",
    "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH",
    "BEGIN:VEVENT",
    `UID:${id}@nitrosportsacademy.com`,
    `DTSTAMP:${stamp}`,
    `DTSTART;TZID=America/Chicago:${startDT}`,
    `DTEND;TZID=America/Chicago:${endDT}`,
    `SUMMARY:${cageLabel} - Nitro Sports Academy`,
    `DESCRIPTION:Your 30-min cage booking is confirmed!\\nPlayer: ${booking.player_name}\\nLocation: 3710 John Lunn Rd\\, Ste 2\\, Spring Hill\\, TN 37174\\nQuestions? Call Pedro at (615) 870-8077`,
    "LOCATION:3710 John Lunn Rd\\, Ste 2\\, Spring Hill\\, TN 37174",
    "END:VEVENT",
    "END:VCALENDAR"
  ].join("\r\n");
}
__name(generateICS, "generateICS");
async function createCalendarEvent(token, calId, booking) {
  const start = slotStart(booking.date, booking.time);
  const h = parseInt(start.slice(11, 13));
  const end = `${booking.date}T${String(h + 1).padStart(2, "0")}:${start.slice(14, 16)}:00`;
  const disc = { hitting: "⚾ Hitting", pitching: "\u{1F3AF} Pitching", catching: "\u{1F9E4} Catching" }[booking.discipline];
  const res = await fetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      summary: `${disc} — ${booking.player_name}`,
      description: [
        `Shared Session | ${CAGE_LABEL[booking.cage_assigned]}`,
        `Player: ${booking.player_name}`,
        `Email: ${booking.player_email ?? "—"}`,
        `Phone: ${booking.player_phone ?? "—"}`,
        booking.player_age ? `Age: ${booking.player_age}` : null,
        `Booked via nitrosportsacademy.com`
      ].filter(Boolean).join("\n"),
      start: { dateTime: start, timeZone: "America/Chicago" },
      end: { dateTime: end, timeZone: "America/Chicago" },
      colorId: booking.discipline === "hitting" ? "9" : booking.discipline === "pitching" ? "5" : "2"
    })
  });
  if (!res.ok) throw new Error(`GCal create: ${await res.text()}`);
  return await res.json();
}
__name(createCalendarEvent, "createCalendarEvent");
async function deleteCalendarEvent(token, calId, eventId) {
  const res = await fetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${eventId}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!res.ok && res.status !== 404 && res.status !== 410) throw new Error(`GCal delete: ${res.status}`);
}
__name(deleteCalendarEvent, "deleteCalendarEvent");
async function pickCage(db, date, time, discipline) {
  return discipline === "pitching" ? "pitching_lane" : "cage_2";
}
__name(pickCage, "pickCage");
async function createScheduleCalendarEvent(token, calId, booking) {
  const start = slotStart(booking.date, booking.time);
  const end = addMinutes(booking.date, start, booking.duration ?? 30);
  const res = await fetch(`https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      summary: `${booking.player_name} — ${CAGE_LABEL[booking.cage_assigned] ?? booking.cage_assigned}`,
      description: [
        `Cage Booking (30 min) | ${CAGE_LABEL[booking.cage_assigned] ?? booking.cage_assigned}`,
        `Player: ${booking.player_name}`,
        `Email: ${booking.player_email ?? "—"}`,
        `Phone: ${booking.player_phone ?? "—"}`,
        `Booked via nitrosportsacademy.com/schedule.html`
      ].join("\n"),
      start: { dateTime: start, timeZone: "America/Chicago" },
      end: { dateTime: end, timeZone: "America/Chicago" }
    })
  });
  if (!res.ok) throw new Error(`GCal create: ${await res.text()}`);
  return await res.json();
}
__name(createScheduleCalendarEvent, "createScheduleCalendarEvent");
async function sendBookingRequestNotification(booking, env, autoConfirmed = false) {
  const cageLabel = CAGE_LABEL[booking.cage] ?? booking.cage;
  const statusLabel = autoConfirmed ? "Auto-Confirmed Booking" : "New Cage Booking Request";
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#fff;font-size:18px;margin:0 0 16px">${statusLabel}</h2>
    ${autoConfirmed ? '<p style="color:#4ade80;font-size:13px;margin:0 0 16px;">✅ This booking was auto-confirmed and added to Google Calendar.</p>' : ''}
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Cage</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${cageLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Date</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.date}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Time</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.time} (${booking.duration ?? 30} min)</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Player</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Email</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_email ?? "—"}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Phone</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_phone ?? "—"}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">SMS Confirmation</td><td style="text-align:right;padding:8px 0;font-weight:600;color:${booking.sms_consent ? '#4ade80' : '#9AA0B4'};border-bottom:1px solid #2B3558">${booking.sms_consent ? '✅ Opted in' : 'No'}</td></tr>
      ${booking.heard_about ? `<tr><td style="color:#9AA0B4;padding:8px 0">How They Heard</td><td style="color:#fff;text-align:right;padding:8px 0">${booking.heard_about}</td></tr>` : ''}
    </table>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">View bookings at <a href="https://nitrosportsacademy.com/admin-dashboard.html" style="color:#3d65cc">the admin dashboard</a>.</p>
</div>
</body></html>`;
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
      reply_to: ["coach.pedro.tn@gmail.com"],
      to: ["coach.pedro.tn@gmail.com"],
      bcc: ["nicholas.vastano@gmail.com"],
      subject: `${autoConfirmed ? "Auto-Confirmed" : "New Booking Request"} — ${cageLabel} on ${booking.date} at ${booking.time}`,
      html
    })
  });
  if (!res.ok) throw new Error(`Resend error ${res.status}: ${await res.text()}`);
}
__name(sendBookingRequestNotification, "sendBookingRequestNotification");
async function sendAutoConfirmedEmail(booking, id, env) {
  const cageLabel = CAGE_LABEL[booking.cage] ?? booking.cage;
  const [t, ap] = booking.time.split(" ");
  let [h, m] = t.split(":").map(Number);
  if (ap === "PM" && h !== 12) h += 12;
  if (ap === "AM" && h === 12) h = 0;
  const pad = (n) => String(n).padStart(2, "0");
  const endH = m === 30 ? h + 1 : h;
  const endM = m === 30 ? 0 : 30;
  const dateNoHyphens = booking.date.replace(/-/g, "");
  const gcalStart = `${dateNoHyphens}T${pad(h)}${pad(m)}00`;
  const gcalEnd   = `${dateNoHyphens}T${pad(endH)}${pad(endM)}00`;
  const gcalLink  = `https://calendar.google.com/calendar/render?action=TEMPLATE&text=${encodeURIComponent(cageLabel + ' - Nitro Sports Academy')}&dates=${gcalStart}/${gcalEnd}&ctz=America%2FChicago&details=${encodeURIComponent('30-min cage booking at Nitro Sports Academy\n3710 John Lunn Rd, Ste 2, Spring Hill, TN 37174\nQuestions? Call Pedro at (615) 870-8077')}&location=${encodeURIComponent('3710 John Lunn Rd, Ste 2, Spring Hill, TN 37174')}`;

  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#fff;font-size:20px;margin:0 0 6px">You're Booked! ✅</h2>
    <p style="color:#9AA0B4;font-size:14px;margin:0 0 24px">Hi ${booking.player_name}, your 30-min slot is confirmed. See you out there!</p>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Cage</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${cageLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Date</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.date}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Time</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.time} CT</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Duration</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0">30 minutes</td></tr>
    </table>
  </div>
  <div style="background:#1C2540;border-radius:8px;padding:24px;margin-bottom:20px;text-align:center">
    <p style="color:#9AA0B4;font-size:13px;margin:0 0 16px;">Save this event to your calendar. A .ics file is attached, or use the button below:</p>
    <a href="${gcalLink}" target="_blank" style="display:inline-block;background:#2B4FA8;color:#fff;text-decoration:none;padding:12px 28px;border-radius:5px;font-family:Arial,sans-serif;font-size:14px;font-weight:700;">Add to Google Calendar</a>
  </div>
  <div style="background:#1C2540;border-radius:8px;padding:20px;margin-bottom:20px">
    <p style="color:#9AA0B4;font-size:13px;margin:0 0 8px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;">Location</p>
    <p style="color:#fff;font-size:14px;margin:0;">3710 John Lunn Rd, Ste 2<br>Spring Hill, TN 37174</p>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">Questions? Reply to this email or call Pedro at <a href="tel:6158708077" style="color:#3d65cc;">(615) 870-8077</a>.</p>
  <div style="text-align:center;margin-top:24px;font-size:12px;color:#6B7189">Nitro Sports Academy &middot; nitrosportsacademy.com</div>
</div>
</body></html>`;

  const icsContent = generateICS(booking, id);
  const icsBase64 = btoa(unescape(encodeURIComponent(icsContent)));

  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
      reply_to: ["coach.pedro.tn@gmail.com"],
      to: [booking.player_email],
      subject: `Booking Confirmed — ${cageLabel} on ${booking.date} at ${booking.time}`,
      html,
      attachments: [{ filename: "nitro-booking.ics", content: icsBase64 }]
    })
  });
  if (!res.ok) throw new Error(`Resend error ${res.status}: ${await res.text()}`);
}
__name(sendAutoConfirmedEmail, "sendAutoConfirmedEmail");
async function sendCancellationEmail(booking, env) {
  if (!booking.player_email) return;
  const cageLabel = CAGE_LABEL[booking.cage_assigned] ?? booking.cage_assigned ?? "your session";
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#fff;font-size:20px;margin:0 0 6px">Booking Cancelled</h2>
    <p style="color:#9AA0B4;font-size:14px;margin:0 0 24px">Hi ${booking.player_name}, your booking below has been cancelled.</p>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Cage</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${cageLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Date</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.date}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Time</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0">${booking.time} CT</td></tr>
    </table>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">If you'd like to rebook, head back to <a href="https://nitrosportsacademy.com/schedule.html" style="color:#3d65cc">the schedule page</a>. Questions? Reply to this email or call Pedro at <a href="tel:6158708077" style="color:#3d65cc;">(615) 870-8077</a>.</p>
  <div style="text-align:center;margin-top:24px;font-size:12px;color:#6B7189">Nitro Sports Academy &middot; nitrosportsacademy.com</div>
</div>
</body></html>`;
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
      reply_to: ["coach.pedro.tn@gmail.com"],
      to: [booking.player_email],
      subject: `Booking Cancelled — ${cageLabel} on ${booking.date} at ${booking.time}`,
      html
    })
  });
  if (!res.ok) throw new Error(`Resend error ${res.status}: ${await res.text()}`);
}
__name(sendCancellationEmail, "sendCancellationEmail");
var src_default = {
  async fetch(request, env) {
    _currentRequestOrigin = request.headers.get("Origin");
    const url = new URL(request.url);
    const method = request.method;
    const path = url.pathname;
    // Test mode: ?test=1 forces sandbox Square credentials
    if (url.searchParams.get("test") === "1") {
      env = { ...env, SQUARE_ENV: "sandbox" };
    }
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });

    // ── Public clinic endpoints (no auth) ───────────────────────────────────
    if (method === "POST" && path === "/pitching-clinic/checkout") {
      let body;
      try { body = await request.json(); } catch { return err("Invalid JSON"); }
      const { player_name, player_age, skill_level, current_team, heard_about,
              parent_name, phone, email } = body;
      if (!player_name || !parent_name || !email) return err("player_name, parent_name, and email are required");
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      const prePopulated = { buyer_email: email };
      if (phone) {
        const cleaned = phone.replace(/\D/g, "");
        if (cleaned.length === 10) prePopulated.buyer_phone_number = `+1${cleaned}`;
        else if (cleaned.length === 11) prePopulated.buyer_phone_number = `+${cleaned}`;
      }
      const sqRes = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
        method: "POST",
        headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" },
        body: JSON.stringify({
          idempotency_key: id,
          quick_pay: { name: `Pitching Clinic — ${player_name} (Jan 23, 2027)`, price_money: { amount: 10000, currency: "USD" }, location_id: squareLocationId(env) },
          checkout_options: { redirect_url: `https://nitrosportsacademy.com/pitching-clinic.html?payment=success&reg=${id}` },
          pre_populated_data: prePopulated
        })
      });
      if (!sqRes.ok) {
        const sqErr = await sqRes.text();
        console.error("Square checkout error:", sqErr);
        return err(`Payment setup failed: ${sqRes.status}`, 500);
      }
      const sqData = await sqRes.json();
      const checkoutUrl = sqData.payment_link.url;
      const orderId = sqData.payment_link.order_id;
      await env.DB.prepare(
        `INSERT INTO clinic_registrations (id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status, square_order_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
      ).bind(id, player_name, player_age ?? "", skill_level ?? "", current_team ?? "", heard_about ?? "", parent_name, phone ?? "", email, orderId, now).run();
      if (env.CLINIC_SHEET_WEBHOOK) {
        fetch(env.CLINIC_SHEET_WEBHOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status: "pending", registered_at: now }) }).catch(() => {});
      }
      return json({ ok: true, id, checkout_url: checkoutUrl });
    }

    if (method === "POST" && path === "/pitching-clinic/confirm") {
      let body;
      try { body = await request.json(); } catch { return err("Invalid JSON"); }
      const { id } = body;
      if (!id) return err("id required");
      const reg = await env.DB.prepare("SELECT * FROM clinic_registrations WHERE id=?").bind(id).first();
      if (!reg) return err("Registration not found", 404);
      await env.DB.prepare("UPDATE clinic_registrations SET payment_status='paid' WHERE id=?").bind(id).run();
      const icsContent = [
        "BEGIN:VCALENDAR","VERSION:2.0","PRODID:-//Nitro Sports Academy//Pitching Clinic//EN","CALSCALE:GREGORIAN","METHOD:REQUEST",
        "BEGIN:VEVENT",`UID:clinic-${id}@nitrosportsacademy.com`,
        "DTSTAMP:" + new Date().toISOString().replace(/[-:]/g, "").split(".")[0] + "Z",
        "DTSTART:20270123T160000Z","DTEND:20270123T180000Z",
        `SUMMARY:Nitro Pitching Clinic — ${reg.player_name}`,
        "DESCRIPTION:2-hour hands-on pitching clinic with Coach Matt Spann (Tampa Bay Rays / Nationals).",
        "LOCATION:Nitro Sports Academy\\, Spring Hill\\, TN",
        "STATUS:CONFIRMED","END:VEVENT","END:VCALENDAR"
      ].join("\r\n");
      const icsBase64 = btoa(unescape(encodeURIComponent(icsContent)));
      const emailHtml = `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:0;background:#0d1826;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"><table width="100%" cellpadding="0" cellspacing="0" style="background:#0d1826;padding:40px 20px;"><tr><td align="center"><table width="560" cellpadding="0" cellspacing="0" style="background:#0f1e35;border-radius:16px;overflow:hidden;max-width:560px;width:100%;"><tr><td style="background:#ef4444;padding:6px 24px;text-align:center;"><p style="margin:0;color:#fff;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;">⚾ Registration Confirmed</p></td></tr><tr><td style="padding:32px 32px 8px;"><h1 style="margin:0 0 8px;color:#fff;font-size:26px;font-weight:900;">You're registered!</h1><p style="margin:0;color:#94a3b8;font-size:16px;line-height:1.6;"><strong style="color:#fff">${reg.player_name}</strong> is all set for the Nitro Sports Academy Pitching Clinic.</p></td></tr><tr><td style="padding:24px 32px;"><table width="100%" cellpadding="0" cellspacing="0" style="background:#1e2f47;border-radius:12px;"><tr><td style="padding:16px 20px;"><p style="margin:0 0 10px;color:#94a3b8;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;">Event Details</p><p style="margin:0 0 8px;color:#fff;font-size:15px;">📅 <strong>Saturday, January 23rd</strong> · 10:00 AM – 12:00 PM</p><p style="margin:0 0 8px;color:#fff;font-size:15px;">📍 Nitro Sports Academy, Spring Hill, TN</p><p style="margin:0;color:#fff;font-size:15px;">💵 $100 — <span style="color:#4ade80;font-weight:700;">Payment confirmed ✓</span></p></td></tr></table></td></tr><tr><td style="padding:0 32px 24px;"><p style="margin:0 0 12px;color:#94a3b8;font-size:14px;line-height:1.7;"><strong style="color:#fff">Coach Matt Spann</strong> (former Tampa Bay Rays / Nationals, 7 years pro) will lead a 2-hour hands-on session covering mental preparation, pitching warmup routines, and in-game stress relief.</p><table width="100%" cellpadding="0" cellspacing="0" style="background:#1e2f47;border-radius:12px;margin-top:16px;"><tr><td style="padding:16px 20px;"><p style="margin:0 0 8px;color:#94a3b8;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;">What to Bring</p><p style="margin:0;color:#cbd5e1;font-size:14px;line-height:1.8;">👟 Turf shoes or tennis shoes<br>🧤 Glove &amp; hat<br>💧 Water bottle</p></td></tr></table></td></tr><tr><td style="padding:0 32px 32px;"><p style="margin:0 0 4px;color:#475569;font-size:13px;">A calendar invite is attached — tap it to save the event.</p><p style="margin:0;color:#475569;font-size:13px;">Questions? Reply to this email or visit <a href="https://nitrosportsacademy.com" style="color:#3b82f6;">nitrosportsacademy.com</a></p></td></tr></table></td></tr></table></body></html>`;
      if (env.RESEND_API_KEY) {
        fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
          body: JSON.stringify({ from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>", to: [reg.email], cc: ["coach.pedro.tn@gmail.com"], bcc: ["nicholas.vastano@gmail.com"], reply_to: "coach.pedro.tn@gmail.com", subject: `You're registered! Nitro Pitching Clinic — Jan 23rd`, html: emailHtml, attachments: [{ filename: "nitro-pitching-clinic-jan23.ics", content: icsBase64 }] })
        }).catch(e => console.error("Email send error:", e));
      }
      return json({ ok: true });
    }

    if (method === "POST" && path === "/auth/login") {
      const { username, password } = await request.json();
      if (username !== env.ADMIN_USERNAME || password !== env.ADMIN_PASSWORD)
        return err("Invalid credentials", 401);
      const token = await signJWT(
        { sub: username, exp: Math.floor(Date.now() / 1e3) + 60 * 60 * 24 * 7 },
        env.JWT_SECRET
      );
      return json({ token });
    }
    if (method === "POST" && path === "/webhooks/calendly") {
      const payload = await request.json();
      const event = payload?.event;
      const invitee = payload?.payload?.invitee;
      const calendlyEvent = payload?.payload?.event;
      if (event === "invitee.created" && invitee?.email) {
        const row = await env.DB.prepare("SELECT id FROM clients WHERE email = ?").bind(invitee.email).first();
        if (row) {
          await env.DB.prepare(
            "INSERT INTO bookings (id,client_id,calendly_event_id,event_type,start_time,end_time) VALUES (?,?,?,?,?,?)"
          ).bind(
            uuid(), row.id,
            calendlyEvent?.uri ?? null,
            payload.payload?.event_type?.name ?? null,
            calendlyEvent?.start_time ?? null,
            calendlyEvent?.end_time ?? null
          ).run();
        }
        // Track in pending_lessons for SMS confirmation flow
        const eventUri = calendlyEvent?.uri;
        if (eventUri) {
          await env.DB.prepare(
            `INSERT OR IGNORE INTO pending_lessons
               (id,calendly_event_uri,client_name,client_email,event_type,start_time,end_time)
             VALUES (?,?,?,?,?,?,?)`
          ).bind(
            uuid(), eventUri,
            invitee.name ?? null,
            invitee.email,
            payload.payload?.event_type?.name ?? null,
            calendlyEvent?.start_time ?? null,
            calendlyEvent?.end_time ?? null
          ).run();
        }
      }
      if (event === "invitee.canceled") {
        const eventUri = calendlyEvent?.uri;
        if (eventUri) {
          await env.DB.prepare(
            "UPDATE pending_lessons SET status='canceled' WHERE calendly_event_uri=? AND status='pending'"
          ).bind(eventUri).run();
        }
      }
      return json({ ok: true });
    }
    if (method === "POST" && path === "/webhooks/sms") {
      // Twilio sends form-encoded body
      const text = await request.text();
      const params = new URLSearchParams(text);
      const from = params.get("From") ?? "";
      const body = (params.get("Body") ?? "").trim().toUpperCase();
      const pedroNumber = "+16158708077";
      // Only process replies from Pedro
      if (from.replace(/\D/g,"") !== pedroNumber.replace(/\D/g,"")) {
        return new Response("<Response/>", { headers: { "Content-Type": "text/xml" } });
      }
      // Find the most recently SMSed pending lesson awaiting reply
      const lesson = await env.DB.prepare(
        `SELECT * FROM pending_lessons
         WHERE sms_sent=1 AND status='pending'
         ORDER BY end_time DESC LIMIT 1`
      ).first();
      if (!lesson) {
        return new Response("<Response/>", { headers: { "Content-Type": "text/xml" } });
      }
      if (body === "YES" || body === "Y") {
        // Find matching lesson package and deduct
        const pkg = await env.DB.prepare(
          `SELECT * FROM lesson_packages
           WHERE lower(client_email)=lower(?) AND sessions_used < total_sessions
           ORDER BY created_at ASC LIMIT 1`
        ).bind(lesson.client_email).first();
        if (pkg) {
          const sessionId = uuid();
          await env.DB.prepare(
            "INSERT INTO lesson_sessions (id,lesson_package_id,used_at) VALUES (?,?,datetime('now'))"
          ).bind(sessionId, pkg.id).run();
          await env.DB.prepare(
            "UPDATE lesson_packages SET sessions_used=sessions_used+1, last_used_at=datetime('now') WHERE id=?"
          ).bind(pkg.id).run();
          const remaining = pkg.total_sessions - pkg.sessions_used - 1;
          await env.DB.prepare("UPDATE pending_lessons SET status='confirmed' WHERE id=?").bind(lesson.id).run();
          if (remaining <= 0) {
            await sendSMS(env, pedroNumber,
              `✅ Lesson logged for ${lesson.client_name}. Package complete (0 left) — time to sell a new one!`);
          } else if (remaining === 1) {
            await sendSMS(env, pedroNumber,
              `✅ Lesson logged for ${lesson.client_name}. 1 lesson left — good time to mention renewal.`);
          } else {
            await sendSMS(env, pedroNumber,
              `✅ Lesson logged for ${lesson.client_name}. ${remaining} lessons remaining.`);
          }
        } else {
          // No package found — log it anyway but flag
          await env.DB.prepare("UPDATE pending_lessons SET status='confirmed' WHERE id=?").bind(lesson.id).run();
          await sendSMS(env, pedroNumber,
            `✅ Got it — but no active package found for ${lesson.client_name} (${lesson.client_email}). Check their account.`);
        }
      } else if (body === "NO" || body === "N") {
        await env.DB.prepare("UPDATE pending_lessons SET status='skipped' WHERE id=?").bind(lesson.id).run();
        await sendSMS(env, pedroNumber, `👍 Skipped — lesson for ${lesson.client_name} not counted.`);
      } else {
        await sendSMS(env, pedroNumber,
          `Reply YES to log the lesson for ${lesson.client_name} or NO to skip.`);
      }
      return new Response("<Response/>", { headers: { "Content-Type": "text/xml" } });
    }
    if (method === "POST" && path === "/webhooks/contact") {
      const b = await request.json();
      const email = (b.email ?? "").trim().toLowerCase();
      if (!email) return json({ ok: true });
      const existing = await env.DB.prepare("SELECT id FROM clients WHERE email = ?").bind(email).first();
      if (existing) return json({ ok: true, duplicate: true });
      const id = uuid();
      await env.DB.prepare(`
        INSERT INTO clients
          (id, first_name, last_name, email, phone, inquiry_type, inquiry_notes, lead_status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'lead')
      `).bind(
        id,
        (b.first_name ?? "").trim() || "Unknown",
        (b.last_name ?? "").trim() || "",
        email,
        (b.phone ?? "").trim() || null,
        (b.interest ?? "").trim() || null,
        (b.message ?? "").trim() || null
      ).run();
      return json({ ok: true, id }, 201);
    }
    if (method === "POST" && path === "/schedule-bookings") {
      const b = await request.json();
      if (!b.player_name) return err("player_name required");
      if (!b.date || !b.time || !b.cage) return err("date, time, and cage required");
      const validCages = ["cage_1", "cage_2", "cage_3", "pitching_lane"];
      if (!validCages.includes(b.cage)) return err("invalid cage");
      const duration = [30, 60].includes(b.duration) ? b.duration : 30;
      const smsConsent = b.sms_consent ? 1 : 0;
      const { results: taken } = await env.DB.prepare(
        `SELECT id FROM bookings WHERE date=? AND time=? AND cage_assigned=? AND booking_type='cage_request' AND status IN ('pending','confirmed','pending_payment')`
      ).bind(b.date, b.time, b.cage).all();
      if (taken.length > 0) return err("This slot has already been requested", 409);

      const isMember = await isActiveMember(b.player_email, b.player_phone, env);
      const clientId = await getClientId(b.player_email, b.player_phone, env);
      const id = uuid();
      const cageLabel = CAGE_LABEL[b.cage] ?? b.cage;

      // Alert if known client with non-active membership books
      if (!isMember) {
        const e = (b.player_email ?? "").trim().toLowerCase();
        const p = normalizePhone(b.player_phone);
        let knownClient = null;
        if (e) knownClient = await env.DB.prepare(`SELECT c.first_name, c.last_name, m.status FROM clients c ${MEMBERSHIP_JOIN} WHERE trim(lower(c.email))=?`).bind(e).first();
        if (!knownClient && p) {
          const { results } = await env.DB.prepare(`SELECT c.first_name, c.last_name, c.phone, m.status FROM clients c ${MEMBERSHIP_JOIN}`).all();
          knownClient = results.find(c => normalizePhone(c.phone) === p) ?? null;
        }
        if (knownClient && knownClient.status && knownClient.status !== "active") {
          const alertMsg = `⚠️ Inactive member booked: ${b.player_name} (${knownClient.status?.toUpperCase()}) just booked ${cageLabel} on ${b.date} at ${b.time}.`;
          try { await sendSMS(env, "+16158708077", alertMsg); } catch(e) { console.error("Alert SMS error:", e.message); }
          try {
            await fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
              body: JSON.stringify({
                from: "Nitro Sports Academy <noreply@nitrosportsacademy.com>",
                to: ["coach.pedro.tn@gmail.com", "nicholas.vastano@gmail.com"],
                subject: `⚠️ Inactive member booked a cage — ${b.player_name}`,
                text: `${alertMsg}\n\nMembership status: ${knownClient.status}\nEmail: ${b.player_email ?? '—'}\nPhone: ${b.player_phone ?? '—'}`
              })
            });
          } catch(e) { console.error("Alert email error:", e.message); }
        }
      }

      if (isMember) {
        await env.DB.prepare(
          `INSERT INTO bookings (id,client_id,date,time,discipline,player_name,player_email,player_phone,status,cage_assigned,booking_type,duration,is_member,payment_status,sms_consent)
           VALUES (?,?,?,?,'cage_request',?,?,?,'confirmed',?,'cage_request',?,1,'n/a',?)`
        ).bind(id, clientId, b.date, b.time, b.player_name.trim(), b.player_email?.trim() || null, b.player_phone?.trim() || null, b.cage, duration, smsConsent).run();
        let gcalEventId = null;
        try {
          const token = await getGCalToken(env);
          const calId = GCAL_CALENDARS[b.cage];
          const evt = await createScheduleCalendarEvent(token, calId, { ...b, cage_assigned: b.cage, player_name: b.player_name.trim() });
          gcalEventId = evt.id;
          await env.DB.prepare(`UPDATE bookings SET gcal_event_id=? WHERE id=?`).bind(gcalEventId, id).run();
        } catch(e) { console.error("GCal create error:", e.message); }
        try { await sendBookingRequestNotification({ ...b, sms_consent: smsConsent }, env, true); } catch(e) { console.error("Pedro notification error:", e.message); }
        if (b.player_email) {
          try { await sendAutoConfirmedEmail({ ...b }, id, env); } catch(e) { console.error("Player confirmation email error:", e.message); }
        }
        // SMS: member booking confirmation (only if opted in)
        if (b.player_phone && smsConsent) {
          try {
            await sendSMS(env, b.player_phone,
              `Nitro Sports Academy: You're booked! ${cageLabel} on ${b.date} at ${b.time}. Questions? Text Pedro at 615-870-8077. Reply STOP to opt out.`
            );
          } catch(e) { console.error("SMS member confirm error:", e.message); }
        }
        return json({ id, is_member: true }, 201);
      }

      // Non-member: require a signed waiver before holding the slot
      const waiverSigned = await hasSignedWaiver(b.player_email, env);
      if (!waiverSigned) return json({ waiver_required: true }, 412);

      const price = GUEST_CAGE_PRICES[duration] ?? GUEST_CAGE_PRICES[30];
      await env.DB.prepare(
        `INSERT INTO bookings (id,date,time,discipline,player_name,player_email,player_phone,status,cage_assigned,booking_type,duration,is_member,price,payment_status,sms_consent,heard_about)
         VALUES (?,?,?,'cage_request',?,?,?,'pending_payment',?,'cage_request',?,0,?,'unpaid',?,?)`
      ).bind(id, b.date, b.time, b.player_name.trim(), b.player_email?.trim() || null, b.player_phone?.trim() || null, b.cage, duration, price, smsConsent, b.heard_about ?? null).run();
      try { await upsertGuestLead(b, env); } catch(e) { console.error("Guest lead error:", e.message); }

      let paymentLinkUrl = null;
      try {
        const link = await createSquarePaymentLink(id, { ...b, cage: b.cage }, price, duration, env);
        paymentLinkUrl = link.url;
        await env.DB.prepare(`UPDATE bookings SET square_order_id=?, square_payment_link_url=? WHERE id=?`).bind(link.orderId, link.url, id).run();
      } catch(e) { console.error("Square payment link error:", e.message); }

      try { await sendBookingRequestNotification({ ...b, time: `${b.time} (GUEST — payment pending, $${price})`, sms_consent: smsConsent }, env, false); } catch(e) { console.error("Pedro notification error:", e.message); }
      if (b.player_email) {
        try { await sendGuestPaymentPendingEmail({ ...b, duration }, price, paymentLinkUrl, env); } catch(e) { console.error("Guest email error:", e.message); }
      }
      // SMS: alert Pedro about the guest booking
      try {
        await sendSMS(env, "6158708077",
          `Nitro NSA: New guest booking — ${b.player_name.trim()} reserved ${cageLabel} on ${b.date} at ${b.time}. Payment pending ($${price}).`
        );
      } catch(e) { console.error("SMS Pedro alert error:", e.message); }

      return json({ id, is_member: false, payment_required: true, price, payment_link_url: paymentLinkUrl }, 201);
    }
    if (method === "GET" && path === "/debug-waiver-schema") {
      const { results } = await env.DB.prepare("PRAGMA table_info(waivers)").all();
      return json(results);
    }
    if (method === "GET" && path === "/public-config") {
      return json({ square_app_id: env.SQUARE_APP_ID, square_location_id: squareLocationId(env), square_env: env.SQUARE_ENV ?? "sandbox" });
    }
    if (method === "POST" && path === "/membership-signup") {
      const b = await request.json();
      const plan = b.plan;
      if (!MEMBERSHIP_PRICES[plan]) return err("Invalid plan");
      const primary = b.primary ?? {};
      if (!primary.first_name || !primary.last_name || !primary.email || !primary.phone) {
        return err("Primary member name, email, and phone are required");
      }
      const waiverInput = b.waiver ?? {};
      if (!waiverInput.signature || !waiverInput.participant_1_name) {
        return err("Waiver signature and participant name are required");
      }
      const kids = plan === "individual" ? [] : (b.kids ?? []);
      const email = primary.email.trim().toLowerCase();

      const waiverId = uuid();
      try {
        await env.DB.prepare(`
          INSERT INTO waivers
            (id, participant_1_name, participant_1_age, participant_2_name, participant_2_age,
             participant_3_name, participant_3_age, guardian_name, guardian_email, emergency_phone,
             signature, signed_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        `).bind(
          waiverId, waiverInput.participant_1_name, waiverInput.participant_1_age ?? null,
          waiverInput.participant_2_name ?? null, waiverInput.participant_2_age ?? null,
          waiverInput.participant_3_name ?? null, waiverInput.participant_3_age ?? null,
          waiverInput.guardian_name ?? `${primary.first_name} ${primary.last_name}`,
          waiverInput.guardian_email ?? email,
          waiverInput.emergency_phone ?? primary.phone, waiverInput.signature,
          new Date().toISOString()
        ).run();
      } catch(e) {
        console.error("Waiver INSERT error:", e.message);
        return err(`Waiver error: ${e.message}`, 500);
      }

      // ── Monthly Family subscription path ─────────────────────────────────────
      if (plan === "monthly-family") {
        const sourceId = b.source_id;
        if (!sourceId) return err("Payment source required for monthly-family plan");
        const membershipId = uuid();
        const primaryClientId = uuid();
        const startDate = todayCT();
        const renewalDate = nextMonthCT();
        try {
          const existingClient = await env.DB.prepare("SELECT id FROM clients WHERE trim(lower(email))=?").bind(email).first();
          const clientId = existingClient ? existingClient.id : primaryClientId;
          if (!existingClient) {
            await env.DB.prepare(`
              INSERT INTO clients (id,first_name,last_name,email,phone,emergency_contact_name,emergency_contact_phone,lead_status,heard_about)
              VALUES (?,?,?,?,?,?,?,?,?)
            `).bind(clientId, primary.first_name, primary.last_name, email, primary.phone,
              primary.emergency_contact_name ?? null, primary.emergency_contact_phone ?? null, "converted", b.heard_about ?? null).run();
          }
          const squarePhone = normalizePhone(primary.phone);
          const squarePhoneE164 = squarePhone.length === 10 ? `+1${squarePhone}` : undefined;
          const squareCustomerId = await createSquareCustomer(primary.first_name, primary.last_name, email, squarePhoneE164, env);
          await env.DB.prepare("UPDATE clients SET square_customer_id=? WHERE id=?").bind(squareCustomerId, clientId).run();
          const squareCardId = await createSquareCardOnFile(squareCustomerId, sourceId, b.verification_token ?? null, env);
          const planVariationId = await getOrCreateFamilyMonthlyPlanVariationId(env);
          const squareSubscriptionId = await createSquareSubscription(squareCustomerId, squareCardId, planVariationId, env);
          // family_3plus covers any family size (up to 4 members)
          await env.DB.prepare(`
            INSERT INTO memberships (id,client_id,type,start_date,renewal_date,amount_paid,amount_due,status,notes,square_subscription_id)
            VALUES (?,?,?,?,?,?,?,?,?,?)
          `).bind(membershipId, clientId, "family_3plus", startDate, renewalDate, 60, 0, "active", "Monthly Family subscription ($60/mo, up to 4 members). Signed up online.", squareSubscriptionId).run();
          try { await sendMembershipActiveNotification({ first_name: primary.first_name, last_name: primary.last_name, email, phone: primary.phone, heard_about: b.heard_about ?? null }, { type: "monthly-family", amount_paid: 60, amount_due: 0 }, env, b.kids ?? []); } catch(e) { console.error("Monthly family activation email error:", e.message); }
          return json({ membership_id: membershipId, status: "active" }, 201);
        } catch(e) {
          console.error("Monthly family signup error:", e.message);
          return err(e.message || "Could not set up subscription. Please contact us directly.", 500);
        }
      }
      // ─────────────────────────────────────────────────────────────────────────

      // ── Monthly subscription path (card on file via Square SDK) ──────────────
      if (plan === "monthly") {
        const sourceId = b.source_id;
        if (!sourceId) return err("Payment source required for monthly plan");
        const membershipId = uuid();
        const primaryClientId = uuid();
        const startDate = todayCT();
        const renewalDate = nextMonthCT();
        try {
          const existingClient = await env.DB.prepare("SELECT id FROM clients WHERE trim(lower(email))=?").bind(email).first();
          const clientId = existingClient ? existingClient.id : primaryClientId;
          if (!existingClient) {
            await env.DB.prepare(`
              INSERT INTO clients (id,first_name,last_name,email,phone,emergency_contact_name,emergency_contact_phone,lead_status,heard_about)
              VALUES (?,?,?,?,?,?,?,?,?)
            `).bind(clientId, primary.first_name, primary.last_name, email, primary.phone,
              primary.emergency_contact_name ?? null, primary.emergency_contact_phone ?? null, "converted", b.heard_about ?? null).run();
          }
          const squarePhone = normalizePhone(primary.phone);
          const squarePhoneE164 = squarePhone.length === 10 ? `+1${squarePhone}` : undefined;
          const squareCustomerId = await createSquareCustomer(primary.first_name, primary.last_name, email, squarePhoneE164, env);
          await env.DB.prepare("UPDATE clients SET square_customer_id=? WHERE id=?").bind(squareCustomerId, clientId).run();
          const squareCardId = await createSquareCardOnFile(squareCustomerId, sourceId, b.verification_token ?? null, env);
          const planVariationId = await getOrCreateMonthlyPlanVariationId(env);
          const squareSubscriptionId = await createSquareSubscription(squareCustomerId, squareCardId, planVariationId, env);
          const numKids = (b.kids ?? []).filter(k => k.first_name).length;
          const membershipType = numKids === 0 ? "individual" : numKids === 1 ? "family_2" : "family_3plus";
          await env.DB.prepare(`
            INSERT INTO memberships (id,client_id,type,start_date,renewal_date,amount_paid,amount_due,status,notes,square_subscription_id)
            VALUES (?,?,?,?,?,?,?,?,?,?)
          `).bind(membershipId, clientId, membershipType, startDate, renewalDate, 40, 0, "active", "Monthly subscription. Signed up online.", squareSubscriptionId).run();
          try { await sendMembershipActiveNotification({ first_name: primary.first_name, last_name: primary.last_name, email, phone: primary.phone, heard_about: b.heard_about ?? null }, { type: "monthly", amount_paid: 40, amount_due: 0 }, env, b.kids ?? []); } catch(e) { console.error("Monthly activation email error:", e.message); }
          return json({ membership_id: membershipId, status: "active" }, 201);
        } catch(e) {
          console.error("Monthly signup error:", e.message);
          return err(e.message || "Could not set up subscription. Please contact us directly.", 500);
        }
      }
      // ─────────────────────────────────────────────────────────────────────────

      let price = MEMBERSHIP_PRICES[plan];
      let promoId = null;
      let promoCode = null;
      if (b.promo_code) {
        const promo = await env.DB.prepare("SELECT * FROM promo_codes WHERE upper(code)=upper(?) AND active=1").bind(b.promo_code.trim()).first();
        if (promo && !(promo.expires_at && new Date(promo.expires_at) < new Date()) && !(promo.max_uses && promo.use_count >= promo.max_uses)) {
          const applies = promo.applies_to ? JSON.parse(promo.applies_to) : null;
          if (!applies || applies.includes(plan)) {
            const MONTHLY_RATES = { individual: 40, monthly: 40, family_2: 40, family_3plus: 60, 'monthly-family': 60 };
            const monthlyRate = MONTHLY_RATES[plan] ?? 40;
            const discount = promo.discount_type === 'percent'
              ? Math.round(price * promo.discount_value / 100 * 100) / 100
              : promo.discount_type === 'free_months'
              ? Math.min(promo.discount_value * monthlyRate, price)
              : promo.discount_value;
            price = Math.max(0, price - discount);
            promoId = promo.id;
            promoCode = promo.code;
          }
        }
      }
      const startDate = new Date().toISOString().slice(0, 10);
      const renewal = new Date();
      renewal.setFullYear(renewal.getFullYear() + 1);
      const renewalDate = renewal.toISOString().slice(0, 10);
      const membershipId = uuid();
      const primaryClientId = uuid();

      // Reuse existing client record if same email already signed up (retry-safe)
      const existingClient = await env.DB.prepare("SELECT id FROM clients WHERE trim(lower(email))=?").bind(email).first();
      const clientId = existingClient ? existingClient.id : primaryClientId;

      let paymentLinkUrl = null;
      let signupErr = null;
      try {
        if (!existingClient) {
          await env.DB.prepare(`
            INSERT INTO clients (id,first_name,last_name,email,phone,emergency_contact_name,emergency_contact_phone,lead_status,heard_about)
            VALUES (?,?,?,?,?,?,?,?,?)
          `).bind(
            clientId, primary.first_name, primary.last_name, email, primary.phone,
            primary.emergency_contact_name ?? null, primary.emergency_contact_phone ?? null, "converted", b.heard_about ?? null
          ).run();
        }
        // Build notes: include kids' names for family plans
        const kidNames = kids.filter(k => k.first_name).map(k => `${k.first_name} ${k.last_name ?? ''}`.trim()).join(', ');
        const notes = kidNames ? `Signed up online. Children: ${kidNames}` : 'Signed up online';
        await env.DB.prepare(`
          INSERT INTO memberships (id,client_id,type,start_date,renewal_date,amount_paid,amount_due,status,notes,promo_code)
          VALUES (?,?,?,?,?,?,?,?,?,?)
        `).bind(membershipId, clientId, plan, startDate, renewalDate, 0, price, "pending", notes, promoCode).run();
        const link = await createMembershipPaymentLink(membershipId, MEMBERSHIP_TYPE_LABEL[plan] ?? plan, price, email, env);
        paymentLinkUrl = link.url;
        await env.DB.prepare("UPDATE memberships SET square_order_id=? WHERE id=?").bind(link.orderId, membershipId).run();
      } catch(e) {
        console.error("Membership signup error:", e.message);
        signupErr = e.message;
      }

      if (!paymentLinkUrl) return err(signupErr || "Could not create payment link. Please contact us directly.", 500);

      if (promoId) {
        await env.DB.prepare("UPDATE promo_codes SET use_count=use_count+1 WHERE id=?").bind(promoId).run();
      }

      return json({ membership_id: membershipId, payment_link_url: paymentLinkUrl }, 201);
    }
    if (method === "GET" && path === "/waivers/check") {
      const email = url.searchParams.get("email");
      if (!email) return err("email required");
      return json({ signed: await hasSignedWaiver(email, env) });
    }
    if (method === "GET" && path === "/slots") {
      const date = url.searchParams.get("date");
      if (!date) return err("date required");
      const discipline = url.searchParams.get("discipline");
      let q = `SELECT time, discipline, COUNT(*) as booked FROM bookings WHERE date=? AND status IN ('pending','confirmed')`;
      const params = [date];
      if (discipline) { q += ` AND discipline=?`; params.push(discipline); }
      q += ` GROUP BY time, discipline`;
      const { results } = await env.DB.prepare(q).bind(...params).all();
      return json(results);
    }
    if (method === "POST" && path === "/bookings") {
      const b = await request.json();
      if (!b.player_name) return err("player_name required");
      if (!b.date || !b.time || !b.discipline) return err("date, time, and discipline required");
      if (!["hitting", "pitching", "catching"].includes(b.discipline)) return err("invalid discipline");
      const { results: taken } = await env.DB.prepare(
        `SELECT id FROM bookings WHERE date=? AND time=? AND discipline=? AND status IN ('pending','confirmed')`
      ).bind(b.date, b.time, b.discipline).all();
      if (taken.length >= 3) return err("This slot is full", 409);
      const id = uuid();
      await env.DB.prepare(
        `INSERT INTO bookings (id,date,time,discipline,player_name,player_email,player_phone,player_age,status)
         VALUES (?,?,?,?,?,?,?,?,?)`
      ).bind(id, b.date, b.time, b.discipline, b.player_name.trim(), b.player_email?.trim() || null, b.player_phone?.trim() || null, b.player_age ? parseInt(b.player_age) : null, "pending").run();
      return json({ id }, 201);
    }
    if (method === "POST" && path === "/waivers") {
      const b = await request.json();
      if (!b.participant_1_name) return err("participant_1_name is required", 400);
      // emergency_phone is optional
      const id = crypto.randomUUID();
      const ip = request.headers.get("CF-Connecting-IP") ?? null;
      const signed_at = new Date().toISOString();
      await env.DB.prepare(`
        INSERT INTO waivers
          (id, participant_1_name, participant_1_age,
           participant_2_name, participant_2_age,
           participant_3_name, participant_3_age,
           guardian_name, guardian_email, emergency_phone,
           signature, ip_address, signed_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        id, b.participant_1_name, b.participant_1_age ?? null,
        b.participant_2_name ?? null, b.participant_2_age ?? null,
        b.participant_3_name ?? null, b.participant_3_age ?? null,
        b.guardian_name ?? null, b.guardian_email ?? null,
        b.emergency_phone ?? 'N/A', b.signature ?? null, ip, signed_at
      ).run();
      return json({ id, signed_at }, 201);
    }
    const leadEmailMatch = path.match(/^\/leads\/([^/]+)\/email$/);
    if (leadEmailMatch && method === "POST") {
      const b = await request.json();
      if (!b.to || !b.subject || !b.body) return err("to, subject, and body required");
      const html = `<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;color:#222;max-width:600px;margin:0 auto;padding:40px 20px">
        <p style="font-size:1.1rem;line-height:1.7;margin-bottom:24px">${b.body.replace(/\n/g, "<br>")}</p>
        <hr style="border:none;border-top:1px solid #eee;margin:32px 0">
        <p style="font-size:0.85rem;color:#888">Nitro Sports Academy &middot; nitrosportsacademy.com</p>
      </body></html>`;
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
          reply_to: ["coach.pedro.tn@gmail.com"],
          to: [b.to],
          bcc: ["nicholas.vastano@gmail.com"],
          subject: b.subject,
          html,
        }),
      });
      if (!res.ok) return err(`Email error: ${await res.text()}`, 500);
      return json({ ok: true });
    }
    if (method === "POST" && path === "/webhooks/square") {
      const rawBody = await request.text();
      const valid = await verifySquareSignature(request, rawBody, env);
      if (!valid) {
        // Try sandbox key as fallback before rejecting
        const sandboxValid = env.SQUARE_SANDBOX_WEBHOOK_KEY
          ? await verifySquareSignature({ ...request, headers: request.headers }, rawBody, { ...env, SQUARE_ENV: "sandbox" })
          : false;
        if (!sandboxValid) return err("Invalid signature", 401);
      }
      const payload = JSON.parse(rawBody);
      if (payload.type === "payment.updated" || payload.type === "payment.created") {
        const payment = payload.data?.object?.payment;
        if (payment?.status === "COMPLETED" && payment.order_id) {
          const booking = await env.DB.prepare(
            "SELECT * FROM bookings WHERE square_order_id=? AND status='pending_payment'"
          ).bind(payment.order_id).first();
          if (booking) {
            // Mark confirmed immediately to prevent duplicate emails from concurrent webhook events
            const updated = await env.DB.prepare(
              `UPDATE bookings SET status='confirmed', payment_status='paid' WHERE id=? AND status='pending_payment'`
            ).bind(booking.id).run();
            if (!updated.meta?.changes) return json({ ok: true, skipped: "already processed" });

            let gcalEventId = null;
            try {
              const token = await getGCalToken(env);
              const calId = GCAL_CALENDARS[booking.cage_assigned];
              const evt = await createScheduleCalendarEvent(token, calId, booking);
              gcalEventId = evt.id;
              await env.DB.prepare(`UPDATE bookings SET gcal_event_id=? WHERE id=?`).bind(gcalEventId, booking.id).run();
            } catch(e) { console.error("GCal create error:", e.message); }
            if (booking.player_email) {
              try { await sendAutoConfirmedEmail({ ...booking, cage: booking.cage_assigned }, booking.id, env); } catch(e) { console.error("Player confirmation email error:", e.message); }
            }
            // Email Pedro: guest payment received
            try {
              const cageLabel = CAGE_LABEL[booking.cage_assigned] ?? booking.cage_assigned;
              const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-family:Arial,sans-serif;font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#4ade80;font-size:18px;margin:0 0 16px">✅ Guest Payment Received</h2>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Cage</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${cageLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Date</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.date}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Time</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.time} (${booking.duration ?? 30} min)</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Player</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Email</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_email ?? "—"}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Phone</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${booking.player_phone ?? "—"}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Amount Paid</td><td style="color:#4ade80;font-weight:700;text-align:right;padding:8px 0">$${(booking.price ?? 0).toFixed(2)}</td></tr>
    </table>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">View bookings at <a href="https://nitrosportsacademy.com/admin-dashboard.html" style="color:#3d65cc">the admin dashboard</a>.</p>
</div>
</body></html>`;
              await fetch("https://api.resend.com/emails", {
                method: "POST",
                headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
                body: JSON.stringify({
                  from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>",
                  reply_to: ["coach.pedro.tn@gmail.com"],
                  to: ["coach.pedro.tn@gmail.com"],
                  bcc: ["nicholas.vastano@gmail.com"],
                  subject: `💰 Payment Received — ${cageLabel} on ${booking.date} at ${booking.time}`,
                  html
                })
              });
            } catch(e) { console.error("Guest payment confirmed email error:", e.message); }
            // SMS: guest booking confirmed after payment (always send if phone provided)
            if (booking.player_phone) {
              try {
                const cageLabel = CAGE_LABEL[booking.cage_assigned] ?? booking.cage_assigned;
                await sendSMS(env, booking.player_phone,
                  `Nitro Sports Academy: Payment received — you're confirmed! ${cageLabel} on ${booking.date} at ${booking.time}. Building access code: ${env.GUEST_ACCESS_CODE}. Questions? Text 615-870-8077. Reply STOP to opt out.`
                );
              } catch(e) { console.error("SMS guest confirm error:", e.message); }
            }
          }
          const membership = await env.DB.prepare(
            "SELECT * FROM memberships WHERE square_order_id=? AND status='pending'"
          ).bind(payment.order_id).first();
          if (membership) {
            const price = membership.custom_price ?? membership.amount_due ?? MEMBERSHIP_PRICES[membership.type] ?? 0;
            await env.DB.prepare("UPDATE memberships SET status='active', amount_paid=?, amount_due=0 WHERE id=?")
              .bind(price, membership.id).run();
            try {
              const client = membership.client_id
                ? await env.DB.prepare("SELECT * FROM clients WHERE id=?").bind(membership.client_id).first()
                : await env.DB.prepare("SELECT * FROM clients WHERE household_id=? AND household_role='contact'").bind(membership.household_id).first();
              if (client) await sendMembershipActiveNotification(client, membership, env);
            } catch(e) { console.error("Membership activation email error:", e.message); }
          }
          const renewingMembership = await env.DB.prepare(
            "SELECT * FROM memberships WHERE pending_renewal_order_id=?"
          ).bind(payment.order_id).first();
          if (renewingMembership) {
            const price = renewingMembership.custom_price ?? MEMBERSHIP_PRICES[renewingMembership.type] ?? 0;
            const prevRenewal = renewingMembership.renewal_date ? new Date(renewingMembership.renewal_date) : new Date();
            prevRenewal.setFullYear(prevRenewal.getFullYear() + 1);
            const nextRenewal = prevRenewal.toISOString().slice(0, 10);
            await env.DB.prepare(
              "UPDATE memberships SET amount_paid=?, amount_due=0, renewal_date=?, status='active', pending_renewal_order_id=NULL WHERE id=?"
            ).bind(price, nextRenewal, renewingMembership.id).run();
          }
          // Gift certificate payment
          const giftCert = await env.DB.prepare(
            "SELECT * FROM gift_certificates WHERE square_order_id=? AND status='pending'"
          ).bind(payment.order_id).first();
          if (giftCert) {
            await env.DB.prepare("UPDATE gift_certificates SET status='paid' WHERE id=?").bind(giftCert.id).run();
            // Auto-create lesson package for Pedro
            try {
              await env.DB.prepare(
                `INSERT INTO lesson_packages (id,client_name,client_email,client_phone,sport,total_sessions,sessions_used,notes,gift_certificate_id,created_at)
                 VALUES (?,?,?,?,?,?,0,?,?,datetime('now'))`
              ).bind(uuid(), giftCert.recipient_name, giftCert.email, null, giftCert.sport ?? 'baseball', giftCert.sessions ?? 1,
                `Gift certificate purchased by ${giftCert.purchaser_name}`, giftCert.id).run();
            } catch(e) { console.error("Auto-create lesson package error:", e.message); }
            const certUrl = `https://nitrosportsacademy.com/gift-certificate.html?id=${giftCert.id}`;
            const sportLabel = (giftCert.sport ?? 'baseball').charAt(0).toUpperCase() + (giftCert.sport ?? 'baseball').slice(1);
            const sessionsLabel = giftCert.sessions === 1 ? '1 Lesson' : `${giftCert.sessions}-Lesson Package`;
            // Notification email to Pedro (BCC Nick)
            try {
              await fetch("https://api.resend.com/emails", {
                method: "POST",
                headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
                body: JSON.stringify({
                  from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>",
                  to: ["coach.pedro.tn@gmail.com"],
                  bcc: ["nicholas.vastano@gmail.com"],
                  subject: `🎁 Gift Certificate Sold — ${sportLabel} ${sessionsLabel} for ${giftCert.recipient_name}`,
                  html: `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#4ade80;font-size:18px;margin:0 0 16px">🎁 Gift Certificate Purchased</h2>
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Recipient</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${giftCert.recipient_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Purchased By</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${giftCert.purchaser_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Email</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${giftCert.email}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Sport</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${sportLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Package</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${sessionsLabel}</td></tr>
      ${giftCert.message ? `<tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Message</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${giftCert.message}</td></tr>` : ''}
      <tr><td style="color:#9AA0B4;padding:8px 0">Amount</td><td style="color:#4ade80;font-weight:700;text-align:right;padding:8px 0">$${(giftCert.amount ?? 0).toFixed(2)}</td></tr>
    </table>
  </div>
  <p style="color:#9AA0B4;font-size:13px;text-align:center">View all gift certificates in the <a href="https://nitrosportsacademy.com/admin-dashboard.html" style="color:#3d65cc">admin dashboard</a>.</p>
</div>
</body></html>`
                })
              });
            } catch(e) { console.error("Gift cert Pedro notification error:", e.message); }
            // Certificate email to purchaser
            try {
              await fetch("https://api.resend.com/emails", {
                method: "POST",
                headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
                body: JSON.stringify({
                  from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>",
                  reply_to: ["coach.pedro.tn@gmail.com"],
                  to: [giftCert.email],
                  bcc: [],
                  subject: `🎁 Your Gift Certificate is Ready — Nitro Sports Academy`,
                  html: `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:560px;margin:0 auto;padding:40px 20px">
  <div style="font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px;margin-bottom:20px">
    <h2 style="color:#4ade80;font-size:18px;margin:0 0 16px">🎁 Payment Received — Gift Certificate Ready!</h2>
    <p style="color:#C8CDD9;margin:0 0 20px">Thank you, ${giftCert.purchaser_name}! Your gift certificate for <strong style="color:#fff">${giftCert.recipient_name}</strong> is ready to print.</p>
    <table style="width:100%;border-collapse:collapse;margin-bottom:20px">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">To</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${giftCert.recipient_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Sport</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${sportLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Package</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${sessionsLabel}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Amount Paid</td><td style="color:#4ade80;font-weight:700;text-align:right;padding:8px 0">$${(giftCert.amount ?? 0).toFixed(2)}</td></tr>
    </table>
    <div style="text-align:center">
      <a href="${certUrl}" style="display:inline-block;background:#c0392b;color:#E8B84B;font-weight:700;text-decoration:none;padding:14px 32px;border-radius:8px;font-size:1rem;text-transform:uppercase;letter-spacing:0.08em">View & Print Certificate →</a>
    </div>
    <p style="color:#9AA0B4;font-size:12px;margin-top:16px;text-align:center">Or copy this link: <a href="${certUrl}" style="color:#3d65cc">${certUrl}</a></p>
  </div>
  <p style="color:#9AA0B4;font-size:12px;text-align:center">Questions? Call or text <a href="tel:6158708077" style="color:#3d65cc">(615) 870-8077</a></p>
</div>
</body></html>`
                })
              });
            } catch(e) { console.error("Gift cert email error:", e.message); }
          }
        }
      }
      if (payload.type === "subscription.updated") {
        const sub = payload.data?.object?.subscription;
        // Successful renewal: Square provides charged_through_date after each billing cycle
        if (sub?.status === "ACTIVE" && sub.id && sub.charged_through_date) {
          const membership = await env.DB.prepare(
            "SELECT * FROM memberships WHERE square_subscription_id = ?"
          ).bind(sub.id).first();
          if (membership) {
            await env.DB.prepare(
              "UPDATE memberships SET renewal_date=?, status='active', amount_due=0 WHERE id=?"
            ).bind(sub.charged_through_date, membership.id).run();
            console.log("Subscription renewal_date updated", sub.id, sub.charged_through_date);
          }
        }
        if (sub?.status === "DELINQUENT" && sub.id) {
          const membership = await env.DB.prepare(
            "SELECT m.*, c.first_name, c.last_name, c.email, c.phone FROM memberships m LEFT JOIN clients c ON c.id = m.client_id WHERE m.square_subscription_id = ?"
          ).bind(sub.id).first();
          if (membership) {
            await env.DB.prepare("UPDATE memberships SET status='past_due' WHERE id=?").bind(membership.id).run();
            // Email alert
            try {
              await fetch("https://api.resend.com/emails", {
                method: "POST",
                headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
                body: JSON.stringify({
                  from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>",
                  reply_to: ["coach.pedro.tn@gmail.com"],
                  to: ["coach.pedro.tn@gmail.com"],
                  bcc: ["nicholas.vastano@gmail.com"],
                  subject: `⚠️ Subscription Payment Failed — ${membership.first_name} ${membership.last_name}`,
                  html: `<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;background:#0D1321;color:#C8CDD9;padding:40px 20px">
<div style="max-width:560px;margin:0 auto">
  <div style="font-size:1.1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:24px"><span style="color:#3d65cc">NITRO</span> SPORTS ACADEMY</div>
  <div style="background:#1C2540;border-radius:8px;padding:28px">
    <h2 style="color:#ff7b7b;font-size:18px;margin:0 0 16px">⚠️ Subscription Payment Failed</h2>
    <p style="color:#C8CDD9">Square was unable to charge the card on file for the monthly subscription.</p>
    <table style="width:100%;border-collapse:collapse;margin-top:16px">
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Member</td><td style="color:#fff;font-weight:600;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${membership.first_name} ${membership.last_name}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Email</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${membership.email ?? '—'}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0;border-bottom:1px solid #2B3558">Phone</td><td style="color:#fff;text-align:right;padding:8px 0;border-bottom:1px solid #2B3558">${membership.phone ?? '—'}</td></tr>
      <tr><td style="color:#9AA0B4;padding:8px 0">Amount</td><td style="color:#ff7b7b;font-weight:700;text-align:right;padding:8px 0">$${(membership.amount_paid ?? 40).toFixed(2)}/mo</td></tr>
    </table>
    <p style="color:#9AA0B4;font-size:13px;margin-top:20px">Square will retry automatically. The membership has been marked <strong style="color:#ff7b7b">Past Due</strong> in the admin.</p>
  </div>
</div>
</body></html>`
                })
              });
            } catch(e) { console.error("Subscription failed email error:", e.message); }
            // SMS alert to Pedro
            try {
              await sendSMS(env, "6158708077",
                `Nitro: Monthly payment FAILED for ${membership.first_name} ${membership.last_name} (${membership.phone ?? membership.email}). Square will retry. Check admin.`
              );
            } catch(e) { console.error("Subscription failed SMS error:", e.message); }
          }
        }
      }
      return json({ ok: true });
    }
    // POST /gift-certificates — public, create record + Square payment link
    if (method === "POST" && path === "/gift-certificates") {
      const b = await request.json();
      const { recipient_name, purchaser_name, sport, message } = b;
      const email = b.email ?? b.purchaser_email;
      const package_type = b.package_type ?? b.package;
      if (!recipient_name || !purchaser_name || !email || !sport || !package_type) return err("Missing required fields");
      const GIFT_PACKAGES = {
        single: { name: "Single Baseball/Softball Lesson", sessions: 1, price: 50 },
        "8pack": { name: "8-Lesson Baseball/Softball Package", sessions: 8, price: 360 }
      };
      const pkg = GIFT_PACKAGES[package_type];
      if (!pkg) return err("Invalid package type");
      const id = uuid();
      await env.DB.prepare(
        `INSERT INTO gift_certificates (id, recipient_name, purchaser_name, email, sport, package_type, sessions, amount, message, status, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,'pending', datetime('now'))`
      ).bind(id, recipient_name, purchaser_name, email, sport, package_type, pkg.sessions, pkg.price, message ?? null).run();
      const sportLabel = sport.charAt(0).toUpperCase() + sport.slice(1);
      const res = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${squareToken(env)}`,
          "Content-Type": "application/json",
          "Square-Version": "2024-01-18"
        },
        body: JSON.stringify({
          idempotency_key: uuid(),
          quick_pay: {
            name: `NSA Gift Certificate — ${sportLabel} ${pkg.name}`,
            price_money: { amount: Math.round(pkg.price * 100), currency: "USD" },
            location_id: squareLocationId(env)
          },
          checkout_options: {
            redirect_url: `https://nitrosportsacademy.com/gift-certificate.html?id=${id}`
          },
          pre_populated_data: { buyer_email: email }
        })
      });
      if (!res.ok) { console.error("Square gift cert link error:", await res.text()); return err("Failed to create payment link", 500); }
      const data = await res.json();
      const orderId = data.payment_link.order_id;
      await env.DB.prepare("UPDATE gift_certificates SET square_order_id=? WHERE id=?").bind(orderId, id).run();
      return json({ id, payment_link_url: data.payment_link.url }, 201);
    }

    // GET /gift-certificates/:id — public, fetch for display on certificate page
    const gcMatch = path.match(/^\/gift-certificates\/([^/]+)$/);
    if (method === "GET" && gcMatch) {
      const gc = await env.DB.prepare("SELECT * FROM gift_certificates WHERE id=?").bind(gcMatch[1]).first();
      if (!gc) return err("Not found", 404);
      return json(gc);
    }

    // ── Lesson Packages ──────────────────────────────────────────────────────
    // GET /lesson-packages/upcoming — public, upcoming/recent pending_lessons by email
    if (method === "GET" && path === "/lesson-packages/upcoming") {
      const email = url.searchParams.get("email");
      if (!email) return err("email required");
      // Return pending lessons from the last 7 days through 60 days future, not yet confirmed/skipped
      const { results } = await env.DB.prepare(
        `SELECT id, client_name, event_type, start_time, end_time, status
         FROM pending_lessons
         WHERE lower(client_email)=lower(?)
           AND start_time >= datetime('now', '-7 days')
           AND start_time <= datetime('now', '+60 days')
           AND status != 'skipped'
         ORDER BY start_time ASC`
      ).bind(email.trim()).all();
      return json(results ?? []);
    }

    // GET /lesson-packages/by-email — public, client self-lookup with session history
    if (method === "GET" && path === "/lesson-packages/by-email") {
      const email = url.searchParams.get("email");
      if (!email) return err("email required");
      const { results: pkgs } = await env.DB.prepare(
        "SELECT * FROM lesson_packages WHERE lower(client_email)=lower(?) ORDER BY created_at ASC"
      ).bind(email.trim()).all();
      if (!pkgs || !pkgs.length) return json([]);
      // Attach session history to each package (sequential — D1 doesn't support concurrent queries)
      const withHistory = [];
      for (const p of pkgs) {
        const { results: sessions } = await env.DB.prepare(
          "SELECT id, used_at FROM lesson_sessions WHERE lesson_package_id=? ORDER BY used_at DESC"
        ).bind(p.id).all();
        withHistory.push({ ...p, sessions: sessions ?? [] });
      }
      return json(withHistory);
    }

    if (method === "GET" && path === "/lesson-packages") {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const { results } = await env.DB.prepare(
        "SELECT * FROM lesson_packages ORDER BY created_at DESC"
      ).all();
      return json(results ?? []);
    }
    const lpIdMatch = path.match(/^\/lesson-packages\/([^/]+)$/);
    if (method === "GET" && lpIdMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const lp = await env.DB.prepare("SELECT * FROM lesson_packages WHERE id=?").bind(lpIdMatch[1]).first();
      if (!lp) return err("Not found", 404);
      return json(lp);
    }
    if (method === "POST" && path === "/lesson-packages") {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      if (!b.client_name || !b.total_sessions) return err("client_name and total_sessions required");
      const id = uuid();
      await env.DB.prepare(
        `INSERT INTO lesson_packages (id,client_name,client_email,client_phone,sport,total_sessions,sessions_used,notes,created_at)
         VALUES (?,?,?,?,?,?,?,?,datetime('now'))`
      ).bind(id, b.client_name, b.client_email??null, b.client_phone??null, b.sport??'baseball', b.total_sessions, b.sessions_used??0, b.notes??null).run();
      return json({ id }, 201);
    }
    if (method === "PUT" && lpIdMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      await env.DB.prepare(
        `UPDATE lesson_packages SET client_name=?,client_email=?,client_phone=?,sport=?,total_sessions=?,sessions_used=?,notes=? WHERE id=?`
      ).bind(b.client_name, b.client_email??null, b.client_phone??null, b.sport??'baseball', b.total_sessions, b.sessions_used??0, b.notes??null, lpIdMatch[1]).run();
      return json({ ok: true });
    }
    const lpUsedMatch = path.match(/^\/lesson-packages\/([^/]+)\/mark-used$/);
    if (method === "POST" && lpUsedMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const lp = await env.DB.prepare("SELECT * FROM lesson_packages WHERE id=?").bind(lpUsedMatch[1]).first();
      if (!lp) return err("Not found", 404);
      if (lp.sessions_used >= lp.total_sessions) return err("All sessions already used", 400);
      const sessionId = uuid();
      await env.DB.prepare("INSERT INTO lesson_sessions (id, lesson_package_id, used_at) VALUES (?,?,datetime('now'))").bind(sessionId, lpUsedMatch[1]).run();
      await env.DB.prepare("UPDATE lesson_packages SET sessions_used=sessions_used+1, last_used_at=datetime('now') WHERE id=?").bind(lpUsedMatch[1]).run();
      return json({ ok: true, sessions_used: lp.sessions_used + 1, total_sessions: lp.total_sessions });
    }

    // GET /lesson-packages/:id/sessions — history for one package
    const lpSessionsMatch = path.match(/^\/lesson-packages\/([^/]+)\/sessions$/);
    if (method === "GET" && lpSessionsMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const { results } = await env.DB.prepare(
        "SELECT * FROM lesson_sessions WHERE lesson_package_id=? ORDER BY used_at DESC"
      ).bind(lpSessionsMatch[1]).all();
      return json(results ?? []);
    }

    // GET /gift-certificates-admin — authenticated, list all for admin dashboard
    if (method === "GET" && path === "/gift-certificates-admin") {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const { results } = await env.DB.prepare(
        "SELECT * FROM gift_certificates ORDER BY created_at DESC LIMIT 200"
      ).all();
      return json(results ?? []);
    }

    // DELETE /gift-certificates/:id — authenticated
    const gcDelMatch = path.match(/^\/gift-certificates\/([^/]+)$/);
    if (method === "DELETE" && gcDelMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      await env.DB.prepare("DELETE FROM gift_certificates WHERE id=?").bind(gcDelMatch[1]).run();
      return json({ ok: true });
    }

    // DELETE /lesson-packages/:id — authenticated (also deletes sessions)
    const lpDelMatch = path.match(/^\/lesson-packages\/([^/]+)$/);
    if (method === "DELETE" && lpDelMatch) {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      await env.DB.prepare("DELETE FROM lesson_sessions WHERE lesson_package_id=?").bind(lpDelMatch[1]).run();
      await env.DB.prepare("DELETE FROM lesson_packages WHERE id=?").bind(lpDelMatch[1]).run();
      return json({ ok: true });
    }

    // ── Velocity Board ────────────────────────────────────────────────────────
    // GET /velocity/leaderboard — public
    if (method === "GET" && path === "/velocity/leaderboard") {
      const sport = url.searchParams.get("sport"); // baseball | softball
      const type  = url.searchParams.get("type");  // exit_velo | pitch_speed
      const sex   = url.searchParams.get("sex");   // male | female
      let where = "WHERE 1=1";
      const params = [];
      if (sport) { where += " AND a.sport=?"; params.push(sport); }
      if (type)  { where += " AND r.type=?";  params.push(type); }
      if (sex)   { where += " AND a.sex=?";   params.push(sex); }
      const rows = await env.DB.prepare(`
        SELECT a.id, a.name, a.sport, a.sex, a.birth_year,
               MAX(r.mph) as best_mph,
               COUNT(r.id) as reading_count,
               MAX(r.recorded_at) as last_recorded
        FROM velocity_athletes a
        JOIN velocity_records r ON r.athlete_id=a.id
        ${where}
        GROUP BY a.id ORDER BY best_mph DESC LIMIT 50
      `).bind(...params).all();
      // also get all-time record for this category to flag it
      const record = rows.results && rows.results.length > 0 ? rows.results[0].best_mph : 0;
      const withFlags = (rows.results || []).map((r, i) => ({ ...r, rank: i + 1, is_record: i === 0 }));
      return json(withFlags);
    }

    // GET /velocity/athletes — public (for display board)
    if (method === "GET" && path === "/velocity/athletes") {
      const rows = await env.DB.prepare("SELECT * FROM velocity_athletes ORDER BY name").all();
      return json(rows.results || []);
    }

    // POST /velocity/athletes — authenticated
    if (method === "POST" && path === "/velocity/athletes") {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      if (!b.name || !b.sport || !b.sex || !b.birth_year) return err("Missing required fields");
      const id = uuid();
      await env.DB.prepare("INSERT INTO velocity_athletes (id,name,sport,sex,birth_year,created_at) VALUES (?,?,?,?,?,?)")
        .bind(id, b.name.trim(), b.sport, b.sex, parseInt(b.birth_year), new Date().toISOString()).run();
      return json({ id }, 201);
    }

    // PUT /velocity/athletes/:id — authenticated, edit name/sport/sex/birth_year
    const velAthIdMatch = path.match(/^\/velocity\/athletes\/([^/]+)$/);
    if (method === "PUT" && velAthIdMatch) {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      const fields = [], vals = [];
      if (b.name)       { fields.push("name=?");       vals.push(b.name.trim()); }
      if (b.sport)      { fields.push("sport=?");      vals.push(b.sport); }
      if (b.sex)        { fields.push("sex=?");        vals.push(b.sex); }
      if (b.birth_year) { fields.push("birth_year=?"); vals.push(parseInt(b.birth_year)); }
      if (!fields.length) return err("Nothing to update");
      vals.push(velAthIdMatch[1]);
      await env.DB.prepare(`UPDATE velocity_athletes SET ${fields.join(",")} WHERE id=?`).bind(...vals).run();
      return json({ ok: true });
    }

    // PUT /velocity/records/:id — authenticated, edit mph/type/recorded_at
    const velRecIdMatch = path.match(/^\/velocity\/records\/([^/]+)$/);
    if (method === "PUT" && velRecIdMatch) {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      const fields = [], vals = [];
      if (b.mph)         { fields.push("mph=?");         vals.push(parseInt(b.mph)); }
      if (b.type)        { fields.push("type=?");        vals.push(b.type); }
      if (b.recorded_at) { fields.push("recorded_at=?"); vals.push(b.recorded_at); }
      if (!fields.length) return err("Nothing to update");
      vals.push(velRecIdMatch[1]);
      await env.DB.prepare(`UPDATE velocity_records SET ${fields.join(",")} WHERE id=?`).bind(...vals).run();
      return json({ ok: true });
    }

    // DELETE /velocity/records/:id — authenticated
    if (method === "DELETE" && velRecIdMatch) {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      await env.DB.prepare("DELETE FROM velocity_records WHERE id=?").bind(velRecIdMatch[1]).run();
      return json({ ok: true });
    }

    // DELETE /velocity/athletes/:id — authenticated
    const velAthDelMatch = path.match(/^\/velocity\/athletes\/([^/]+)$/);
    if (method === "DELETE" && velAthDelMatch) {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      await env.DB.prepare("DELETE FROM velocity_records WHERE athlete_id=?").bind(velAthDelMatch[1]).run();
      await env.DB.prepare("DELETE FROM velocity_athletes WHERE id=?").bind(velAthDelMatch[1]).run();
      return json({ ok: true });
    }

    // POST /velocity/records — authenticated
    if (method === "POST" && path === "/velocity/records") {
      const claims = await requireCoachAuth(request, env);
      if (!claims) return err("Unauthorized", 401);
      const b = await request.json();
      if (!b.athlete_id || !b.type || !b.mph) return err("Missing required fields");
      const id = uuid();
      const mph = parseInt(b.mph);
      // check if this is a PR for the athlete
      const prev = await env.DB.prepare("SELECT MAX(mph) as best FROM velocity_records WHERE athlete_id=? AND type=?")
        .bind(b.athlete_id, b.type).first();
      const is_pr = !prev?.best || mph > prev.best;
      // check if this is an all-time record for sport+type+sex
      const athlete = await env.DB.prepare("SELECT * FROM velocity_athletes WHERE id=?").bind(b.athlete_id).first();
      const allTime = athlete ? await env.DB.prepare(`
        SELECT MAX(r.mph) as best FROM velocity_records r
        JOIN velocity_athletes a ON a.id=r.athlete_id
        WHERE a.sport=? AND a.sex=? AND r.type=?
      `).bind(athlete.sport, athlete.sex, b.type).first() : null;
      const is_all_time_record = !allTime?.best || mph > allTime.best;
      const date = b.recorded_at || todayCT();
      await env.DB.prepare("INSERT INTO velocity_records (id,athlete_id,type,mph,recorded_at) VALUES (?,?,?,?,?)")
        .bind(id, b.athlete_id, b.type, mph, date).run();
      return json({ id, is_pr, is_all_time_record }, 201);
    }

    // GET /velocity/athletes/:id/history — public
    const velHistMatch = path.match(/^\/velocity\/athletes\/([^/]+)\/history$/);
    if (method === "GET" && velHistMatch) {
      const rows = await env.DB.prepare(
        "SELECT * FROM velocity_records WHERE athlete_id=? ORDER BY recorded_at DESC"
      ).bind(velHistMatch[1]).all();
      return json(rows.results || []);
    }

    // GET /reports — authenticated, aggregated stats for dashboard
    if (method === "GET" && path === "/reports") {
      const claims = await requireAuth(request, env);
      if (!claims) return err("Unauthorized", 401);

      const [membersByType, membersByStatus, monthlyRevenue, renewalsNext30, newMembersLast6mo] = await Promise.all([
        env.DB.prepare(`
          SELECT type, COUNT(DISTINCT client_id) as count FROM memberships
          WHERE status='active' GROUP BY type ORDER BY count DESC
        `).all(),
        env.DB.prepare(`
          SELECT status, COUNT(DISTINCT client_id) as count FROM memberships GROUP BY status
        `).all(),
        env.DB.prepare(`
          SELECT strftime('%Y-%m', start_date) as month, SUM(amount_paid) as revenue, COUNT(*) as new_members
          FROM memberships WHERE start_date >= date('now','-6 months') GROUP BY month ORDER BY month
        `).all(),
        env.DB.prepare(`
          SELECT COUNT(*) as count FROM memberships
          WHERE status='active' AND renewal_date BETWEEN date('now') AND date('now','+30 days')
        `).first(),
        env.DB.prepare(`
          SELECT strftime('%Y-%m', start_date) as month, COUNT(*) as count
          FROM memberships WHERE start_date >= date('now','-6 months') GROUP BY month ORDER BY month
        `).all(),
      ]);

      const totalRevenue = await env.DB.prepare(
        `SELECT SUM(amount_paid) as total FROM memberships WHERE status='active'`
      ).first();
      const mrr = await env.DB.prepare(
        `SELECT SUM(CASE WHEN type IN ('individual','family_2','family_3plus') THEN amount_paid ELSE 0 END) as mrr
         FROM memberships WHERE status='active' AND square_subscription_id IS NOT NULL`
      ).first();

      return json({
        membersByType: membersByType.results,
        membersByStatus: membersByStatus.results,
        monthlyRevenue: monthlyRevenue.results,
        newMembersLast6mo: newMembersLast6mo.results,
        renewalsNext30: renewalsNext30?.count ?? 0,
        mrr: mrr?.mrr ?? 0,
        totalRevenuePaid: totalRevenue?.total ?? 0,
      });
    }

    // POST /promo-codes/validate — public, check a code and return discount
    if (method === "POST" && path === "/promo-codes/validate") {
      const { code, plan } = await request.json();
      if (!code) return err("code required");
      const promo = await env.DB.prepare("SELECT * FROM promo_codes WHERE upper(code)=upper(?) AND active=1").bind(code.trim()).first();
      if (!promo) return err("Invalid promo code", 404);
      if (promo.expires_at && new Date(promo.expires_at) < new Date()) return err("This promo code has expired", 410);
      if (promo.max_uses && promo.use_count >= promo.max_uses) return err("This promo code has reached its limit", 410);
      const applies = promo.applies_to ? JSON.parse(promo.applies_to) : null;
      if (applies && plan && !applies.includes(plan)) return err("This code doesn't apply to the selected plan", 400);
      const basePrice = plan ? (MEMBERSHIP_PRICES[plan] ?? 0) : 0;
      const MONTHLY_RATES = { individual: 40, monthly: 40, family_2: 40, family_3plus: 60, 'monthly-family': 60 };
      const monthlyRate = MONTHLY_RATES[plan] ?? 40;
      const discount = promo.discount_type === 'percent'
        ? Math.round(basePrice * promo.discount_value / 100 * 100) / 100
        : promo.discount_type === 'free_months'
        ? Math.min(promo.discount_value * monthlyRate, basePrice)
        : promo.discount_value;
      const finalPrice = Math.max(0, basePrice - discount);
      return json({ valid: true, discount_type: promo.discount_type, discount_value: promo.discount_value, discount, final_price: finalPrice, free_months: promo.discount_type === 'free_months' ? promo.discount_value : null });
    }

    // ── Marketplace (public) ────────────────────────────────────────────────

    // GET /marketplace/listings — all active listings
    if (method === "GET" && path === "/marketplace/listings") {
      const { results } = await env.DB.prepare(
        `SELECT * FROM listings WHERE status != 'deleted' ORDER BY created_at DESC`
      ).all();
      return json(results);
    }

    // GET /marketplace/images/:id — serve image from KV
    const imgMatch = path.match(/^\/marketplace\/images\/([^/]+)$/);
    if (imgMatch && method === "GET") {
      if (!env.IMAGES) return err("Image storage not configured", 501);
      const { value, metadata } = await env.IMAGES.getWithMetadata(imgMatch[1], { type: "arrayBuffer" });
      if (!value) return err("Not found", 404);
      return new Response(value, { headers: { ...corsHeaders(), "Content-Type": metadata?.type ?? "image/jpeg", "Cache-Control": "public, max-age=31536000" } });
    }

    // POST /marketplace/listings/:id/interest — "I'm interested" notification
    const interestMatch = path.match(/^\/marketplace\/listings\/([^/]+)\/interest$/);
    if (interestMatch && method === "POST") {
      const lid = interestMatch[1];
      const listing = await env.DB.prepare("SELECT * FROM listings WHERE id=?").bind(lid).first();
      if (!listing) return err("Listing not found", 404);
      const { name, contact } = await request.json();
      if (!name || !contact) return err("name and contact required");
      // Build tap-to-contact links
      const buyerContact = contact.trim();
      const sellerContact = (listing.seller_contact ?? '').trim();
      function contactLink(c, label) {
        if (!c) return `<span style="color:#9AA0B4">—</span>`;
        const digits = c.replace(/\D/g, '');
        const isEmail = c.includes('@');
        const isPhone = !isEmail && digits.length >= 10;
        if (isPhone) {
          const e164 = '+1' + digits.slice(-10);
          const smsBody = encodeURIComponent(`Hey, this is Pedro from Nitro Sports Academy. Someone is interested in your listing!`);
          return `<a href="tel:${e164}" style="display:inline-block;background:#2B4FA8;color:#fff;text-decoration:none;padding:12px 24px;border-radius:6px;font-family:Arial,sans-serif;font-size:15px;font-weight:700;margin-bottom:8px">📞 Call ${label}</a>&nbsp;&nbsp;<a href="sms:${e164}?body=${smsBody}" style="display:inline-block;background:#1a3a7a;color:#fff;text-decoration:none;padding:12px 24px;border-radius:6px;font-family:Arial,sans-serif;font-size:15px;font-weight:700;">💬 Text ${label}</a>`;
        }
        if (isEmail) return `<a href="mailto:${c}" style="display:inline-block;background:#2B4FA8;color:#fff;text-decoration:none;padding:12px 24px;border-radius:6px;font-family:Arial,sans-serif;font-size:15px;font-weight:700;">✉️ Email ${label}</a>`;
        return `<span style="color:#fff;font-size:14px">${c}</span>`;
      }
      const html = `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#0D1321;font-family:Arial,sans-serif;color:#C8CDD9">
<div style="max-width:480px;margin:0 auto;padding:32px 20px">
  <div style="font-size:1rem;font-weight:700;text-transform:uppercase;color:#fff;margin-bottom:20px"><span style="color:#3d65cc">NITRO</span> MARKETPLACE</div>
  <div style="background:#1C2540;border-radius:10px;padding:24px;margin-bottom:16px">
    <div style="font-size:13px;color:#9AA0B4;margin-bottom:4px">Someone wants to buy</div>
    <div style="font-size:20px;font-weight:700;color:#fff;margin-bottom:4px">${listing.title}</div>
    <div style="font-size:22px;font-weight:700;color:#E8B84B">$${parseFloat(listing.price).toFixed(2)}</div>
  </div>
  <div style="display:grid;gap:12px;margin-bottom:20px">
    <div style="background:#1C2540;border-radius:10px;padding:20px">
      <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:#9AA0B4;margin-bottom:6px">Buyer</div>
      <div style="font-size:16px;font-weight:700;color:#fff;margin-bottom:12px">${name}</div>
      <div style="font-size:13px;color:#9AA0B4;margin-bottom:8px">${buyerContact}</div>
      <div>${contactLink(buyerContact, 'Buyer')}</div>
    </div>
    <div style="background:#1C2540;border-radius:10px;padding:20px">
      <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:#9AA0B4;margin-bottom:6px">Seller</div>
      <div style="font-size:16px;font-weight:700;color:#fff;margin-bottom:4px">${listing.seller_name ?? '—'}</div>
      <div style="font-size:13px;color:#9AA0B4;margin-bottom:8px">${sellerContact}</div>
      <div>${contactLink(sellerContact, 'Seller')}</div>
    </div>
  </div>
  <p style="font-size:12px;color:#6B7189;text-align:center;margin:0">Forward their contact info to each other and you're done — the rest is between them.</p>
</div>
</body></html>`;
      await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: "Nitro Marketplace <noreply@nitrosportsacademy.com>",
          to: ["coach.pedro.tn@gmail.com"],
          bcc: ["nicholas.vastano@gmail.com"],
          subject: `🔗 Connect buyer & seller — ${listing.title}`,
          html,
          headers: { "X-Resend-Track-Clicks": "false" },
        }),
      });
      return json({ ok: true });
    }

    // POST /marketplace/upload/public — public image upload (no auth)
    if (method === "POST" && path === "/marketplace/upload/public") {
      if (!env.IMAGES) return err("Image storage not configured", 501);
      const type = (request.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
      const allowed = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif" };
      if (!allowed[type]) return err("Please upload a JPG, PNG, WebP, or GIF image.");
      const bytes = await request.arrayBuffer();
      if (!bytes.byteLength) return err("Empty file");
      if (bytes.byteLength > 5 * 1024 * 1024) return err("Images must be 5 MB or smaller.");
      const id = `${uuid()}.${allowed[type]}`;
      await env.IMAGES.put(id, bytes, { metadata: { type } });
      const origin = new URL(request.url).origin;
      return json({ id, url: `${origin}/marketplace/images/${id}` });
    }

    // POST /marketplace/submit — public self-listing (creates pending, notifies admin)
    if (method === "POST" && path === "/marketplace/submit") {
      const b = await request.json();
      if (!b.title || !b.price || !b.seller_name || !b.seller_contact) {
        return err("title, price, seller_name, and seller_contact required");
      }
      const id = uuid();
      await env.DB.prepare(
        `INSERT INTO listings (id,title,description,price,condition,category,seller_name,seller_contact,image_url,status,created_at)
         VALUES (?,?,?,?,?,?,?,?,?,'pending',datetime('now'))`
      ).bind(id, b.title.trim(), b.description?.trim() ?? null, parseFloat(b.price), b.condition ?? null, b.category?.trim() ?? null, b.seller_name.trim(), b.seller_contact.trim(), b.image_url ?? null).run();
      // Notify Pedro and Nick
      try {
        await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            from: "Nitro Marketplace <noreply@nitrosportsacademy.com>",
            to: ["coach.pedro.tn@gmail.com"],
            bcc: ["nicholas.vastano@gmail.com"],
            subject: `New Marketplace Submission — ${b.title.trim()}`,
            text: `Someone submitted a new listing for review.\n\nTitle: ${b.title.trim()}\nPrice: $${parseFloat(b.price).toFixed(2)}\nCategory: ${b.category ?? '—'}\nCondition: ${b.condition ?? '—'}\nDescription: ${b.description ?? '—'}\n\nSeller: ${b.seller_name.trim()}\nContact: ${b.seller_contact.trim()}\n\nApprove or reject it in the admin dashboard:\nhttps://nitrosportsacademy.com/admin-dashboard.html`,
          }),
        });
      } catch(e) { console.error("Marketplace submission email error:", e.message); }
      return json({ ok: true, id }, 201);
    }

    // GET /bookings/today — public, for TV lane display
    if (method === "GET" && path === "/bookings/today") {
      const today = todayCT();
      const { results } = await env.DB.prepare(
        `SELECT player_name, cage_assigned, time, duration, status, payment_status FROM bookings WHERE date=? AND status IN ('confirmed','pending') ORDER BY time ASC`
      ).bind(today).all();
      return json(results);
    }

    // POST /pitching-clinic/confirm — called by frontend after Square redirect; sends confirmation email
    if (method === "POST" && path === "/pitching-clinic/confirm") {
      let body;
      try { body = await request.json(); } catch { return err("Invalid JSON"); }
      const { id } = body;
      if (!id) return err("id required");

      const reg = await env.DB.prepare("SELECT * FROM clinic_registrations WHERE id=?").bind(id).first();
      if (!reg) return err("Registration not found", 404);

      // Mark confirmed (idempotent)
      await env.DB.prepare("UPDATE clinic_registrations SET payment_status='paid' WHERE id=?").bind(id).run();

      // Build ICS calendar attachment (Jan 23 2027, 10am-12pm CT = UTC-6 in January)
      const icsContent = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Nitro Sports Academy//Pitching Clinic//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:REQUEST",
        "BEGIN:VEVENT",
        `UID:clinic-${id}@nitrosportsacademy.com`,
        "DTSTAMP:" + new Date().toISOString().replace(/[-:]/g, "").split(".")[0] + "Z",
        "DTSTART:20270123T160000Z",
        "DTEND:20270123T180000Z",
        `SUMMARY:Nitro Pitching Clinic — ${reg.player_name}`,
        "DESCRIPTION:2-hour hands-on pitching clinic with Coach Matt Spann (Tampa Bay Rays / Nationals). Covering mental prep\\, warmup routines\\, and in-game stress relief.",
        "LOCATION:Nitro Sports Academy\\, Spring Hill\\, TN",
        "ORGANIZER;CN=Nitro Sports Academy:mailto:pedro@nitrosportsacademy.com",
        "STATUS:CONFIRMED",
        "END:VEVENT",
        "END:VCALENDAR"
      ].join("\r\n");
      const icsBase64 = btoa(unescape(encodeURIComponent(icsContent)));

      const emailHtml = `<!DOCTYPE html>
<html><head><meta charset="utf-8"></head><body style="margin:0;padding:0;background:#0d1826;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0d1826;padding:40px 20px;">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#0f1e35;border-radius:16px;overflow:hidden;max-width:560px;width:100%;">
  <tr><td style="background:#ef4444;padding:6px 24px;text-align:center;">
    <p style="margin:0;color:#fff;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;">⚾ Registration Confirmed</p>
  </td></tr>
  <tr><td style="padding:32px 32px 8px;">
    <h1 style="margin:0 0 8px;color:#fff;font-size:26px;font-weight:900;">You're registered!</h1>
    <p style="margin:0;color:#94a3b8;font-size:16px;line-height:1.6;"><strong style="color:#fff">${reg.player_name}</strong> is all set for the Nitro Sports Academy Pitching Clinic.</p>
  </td></tr>
  <tr><td style="padding:24px 32px;">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#1e2f47;border-radius:12px;padding:20px;">
      <tr><td style="padding:0 20px;">
        <p style="margin:0 0 10px;color:#94a3b8;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;">Event Details</p>
        <p style="margin:0 0 8px;color:#fff;font-size:15px;">📅 <strong>Saturday, January 23rd</strong> · 10:00 AM – 12:00 PM</p>
        <p style="margin:0 0 8px;color:#fff;font-size:15px;">📍 Nitro Sports Academy, Spring Hill, TN</p>
        <p style="margin:0;color:#fff;font-size:15px;">💵 $100 — <span style="color:#4ade80;font-weight:700;">Payment confirmed ✓</span></p>
      </td></tr>
    </table>
  </td></tr>
  <tr><td style="padding:0 32px 24px;">
    <p style="margin:0 0 12px;color:#94a3b8;font-size:14px;line-height:1.7;"><strong style="color:#fff">Coach Matt Spann</strong> (former Tampa Bay Rays / Nationals, 7 years pro) will lead a 2-hour hands-on session covering mental preparation, pitching warmup routines, and in-game stress relief — designed specifically for middle school pitchers.</p>
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#1e2f47;border-radius:12px;margin-top:16px;">
      <tr><td style="padding:16px 20px;">
        <p style="margin:0 0 8px;color:#94a3b8;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;">What to Bring</p>
        <p style="margin:0;color:#cbd5e1;font-size:14px;line-height:1.8;">👟 Turf shoes or tennis shoes<br>🧤 Glove &amp; hat<br>💧 Water bottle</p>
      </td></tr>
    </table>
  </td></tr>
  <tr><td style="padding:0 32px 32px;">
    <p style="margin:0 0 4px;color:#475569;font-size:13px;">A calendar invite is attached — tap it to save the event.</p>
    <p style="margin:0;color:#475569;font-size:13px;">Questions? Reply to this email or visit <a href="https://nitrosportsacademy.com" style="color:#3b82f6;">nitrosportsacademy.com</a></p>
  </td></tr>
</table>
</td></tr></table>
</body></html>`;

      if (env.RESEND_API_KEY) {
        await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            from: "Nitro Sports Academy <pedro@nitrosportsacademy.com>",
            to: [reg.email],
            cc: ["coach.pedro.tn@gmail.com"],
            bcc: ["nicholas.vastano@gmail.com"],
            reply_to: "coach.pedro.tn@gmail.com",
            subject: `You're registered! Nitro Pitching Clinic — Jan 23rd`,
            html: emailHtml,
            attachments: [{
              filename: "nitro-pitching-clinic-jan23.ics",
              content: icsBase64
            }]
          })
        }).catch(e => console.error("Email send error:", e));
      }

      return json({ ok: true });
    }

    // POST /pitching-clinic/checkout — public endpoint (no auth required)
    if (method === "POST" && path === "/pitching-clinic/checkout") {
      let body;
      try { body = await request.json(); } catch { return err("Invalid JSON"); }
      const { player_name, player_age, skill_level, current_team, heard_about,
              parent_name, phone, email } = body;
      if (!player_name || !parent_name || !email) return err("player_name, parent_name, and email are required");

      const id = crypto.randomUUID();
      const now = new Date().toISOString();

      const prePopulated = { buyer_email: email };
      if (phone) {
        const cleaned = phone.replace(/\D/g, "");
        if (cleaned.length === 10) prePopulated.buyer_phone_number = `+1${cleaned}`;
        else if (cleaned.length === 11) prePopulated.buyer_phone_number = `+${cleaned}`;
      }

      const sqRes = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${squareToken(env)}`,
          "Content-Type": "application/json",
          "Square-Version": "2024-01-18"
        },
        body: JSON.stringify({
          idempotency_key: id,
          quick_pay: {
            name: `Pitching Clinic — ${player_name} (Jan 23, 2027)`,
            price_money: { amount: 10000, currency: "USD" },
            location_id: squareLocationId(env)
          },
          checkout_options: {
            redirect_url: `https://nitrosportsacademy.com/pitching-clinic.html?payment=success&reg=${id}`
          },
          pre_populated_data: prePopulated
        })
      });
      if (!sqRes.ok) {
        const sqErr = await sqRes.text();
        console.error("Square checkout error:", sqErr);
        return err(`Payment setup failed: ${sqRes.status}`, 500);
      }
      const sqData = await sqRes.json();
      const checkoutUrl = sqData.payment_link.url;
      const orderId = sqData.payment_link.order_id;

      await env.DB.prepare(
        `INSERT INTO clinic_registrations (id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status, square_order_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
      ).bind(id, player_name, player_age ?? "", skill_level ?? "", current_team ?? "", heard_about ?? "", parent_name, phone ?? "", email, orderId, now).run();

      if (env.CLINIC_SHEET_WEBHOOK) {
        const row = { id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status: "pending", registered_at: now };
        await fetch(env.CLINIC_SHEET_WEBHOOK, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(row),
        }).catch(() => {});
      }

      return json({ ok: true, id, checkout_url: checkoutUrl });
    }

    // ── Promo Codes (admin-only) ────────────────────────────────────────────
    // Note: validate endpoint is public (above); CRUD is admin-only (below auth gate)

    // ── Marketplace (admin-only below) ──────────────────────────────────────

    const claims = await requireAuth(request, env);
    if (!claims) return err("Unauthorized", 401);

    // GET /promo-codes — list all promo codes
    if (method === "GET" && path === "/promo-codes") {
      const { results } = await env.DB.prepare("SELECT * FROM promo_codes ORDER BY created_at DESC").all();
      return json(results);
    }

    // GET /promo-codes/:code/usage — list members who used this code
    const promoUsageMatch = path.match(/^\/promo-codes\/([^/]+)\/usage$/);
    if (promoUsageMatch && method === "GET") {
      const code = promoUsageMatch[1];
      const { results } = await env.DB.prepare(`
        SELECT c.id, c.first_name, c.last_name, c.email,
               m.type as plan, m.amount_due as amount_paid_actual, m.status as membership_status, m.start_date
        FROM memberships m
        JOIN clients c ON c.id = m.client_id
        WHERE upper(m.promo_code)=upper(?)
        ORDER BY m.created_at DESC
      `).bind(code).all();
      return json(results);
    }

    // POST /promo-codes — create promo code
    if (method === "POST" && path === "/promo-codes") {
      const b = await request.json();
      if (!b.code || !b.discount_type || b.discount_value == null) return err("code, discount_type, and discount_value required");
      if (!["flat", "percent", "free_months"].includes(b.discount_type)) return err("discount_type must be flat, percent, or free_months");
      const id = uuid();
      await env.DB.prepare(`
        INSERT INTO promo_codes (id,code,discount_type,discount_value,applies_to,expires_at,max_uses,use_count,active)
        VALUES (?,upper(?),?,?,?,?,?,0,1)
      `).bind(id, b.code.trim(), b.discount_type, b.discount_value,
        b.applies_to ? JSON.stringify(b.applies_to) : null,
        b.expires_at ?? null, b.max_uses ?? null).run();
      return json(await env.DB.prepare("SELECT * FROM promo_codes WHERE id=?").bind(id).first(), 201);
    }

    // PUT /promo-codes/:id — update promo code
    const promoUpdateMatch = path.match(/^\/promo-codes\/([^/]+)$/);
    if (promoUpdateMatch && method === "PUT") {
      const pid = promoUpdateMatch[1];
      const b = await request.json();
      const existing = await env.DB.prepare("SELECT * FROM promo_codes WHERE id=?").bind(pid).first();
      if (!existing) return err("Promo code not found", 404);
      await env.DB.prepare(`
        UPDATE promo_codes SET
          code=upper(?), discount_type=?, discount_value=?, applies_to=?,
          expires_at=?, max_uses=?, active=?
        WHERE id=?
      `).bind(
        (b.code ?? existing.code).trim(), b.discount_type ?? existing.discount_type,
        b.discount_value ?? existing.discount_value,
        b.applies_to != null ? JSON.stringify(b.applies_to) : existing.applies_to,
        b.expires_at !== undefined ? b.expires_at : existing.expires_at,
        b.max_uses !== undefined ? b.max_uses : existing.max_uses,
        b.active !== undefined ? (b.active ? 1 : 0) : existing.active,
        pid
      ).run();
      return json(await env.DB.prepare("SELECT * FROM promo_codes WHERE id=?").bind(pid).first());
    }

    // DELETE /promo-codes/:id — delete promo code
    const promoDeleteMatch = path.match(/^\/promo-codes\/([^/]+)$/);
    if (promoDeleteMatch && method === "DELETE") {
      const pid = promoDeleteMatch[1];
      const existing = await env.DB.prepare("SELECT * FROM promo_codes WHERE id=?").bind(pid).first();
      if (!existing) return err("Promo code not found", 404);
      await env.DB.prepare("DELETE FROM promo_codes WHERE id=?").bind(pid).run();
      return json({ ok: true });
    }

    // POST /marketplace/upload — upload image to KV
    if (method === "POST" && path === "/marketplace/upload") {
      if (!env.IMAGES) return err("Image storage not configured", 501);
      const type = (request.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
      const allowed = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif" };
      if (!allowed[type]) return err("Please upload a JPG, PNG, WebP, or GIF image.");
      const bytes = await request.arrayBuffer();
      if (!bytes.byteLength) return err("Empty file");
      if (bytes.byteLength > 5 * 1024 * 1024) return err("Images must be 5 MB or smaller.");
      const id = `${uuid()}.${allowed[type]}`;
      await env.IMAGES.put(id, bytes, { metadata: { type } });
      const origin = new URL(request.url).origin;
      return json({ id, url: `${origin}/marketplace/images/${id}` });
    }

    // POST /marketplace/listings — create listing
    if (method === "POST" && path === "/marketplace/listings") {
      const b = await request.json();
      if (!b.title || !b.price) return err("title and price required");
      const id = uuid();
      await env.DB.prepare(
        `INSERT INTO listings (id,title,description,price,condition,category,seller_name,seller_contact,image_url,status,created_at)
         VALUES (?,?,?,?,?,?,?,?,?,'available',datetime('now'))`
      ).bind(id, b.title, b.description ?? null, b.price, b.condition ?? null, b.category ?? null, b.seller_name ?? null, b.seller_contact ?? null, b.image_url ?? null).run();
      return json(await env.DB.prepare("SELECT * FROM listings WHERE id=?").bind(id).first(), 201);
    }

    // POST /marketplace/listings/:id/approve — approve pending submission
    const listingApproveMatch = path.match(/^\/marketplace\/listings\/([^/]+)\/approve$/);
    if (listingApproveMatch && method === "POST") {
      const lid = listingApproveMatch[1];
      await env.DB.prepare("UPDATE listings SET status='available' WHERE id=? AND status='pending'").bind(lid).run();
      return json(await env.DB.prepare("SELECT * FROM listings WHERE id=?").bind(lid).first());
    }

    // PUT /marketplace/listings/:id — update listing
    const listingEditMatch = path.match(/^\/marketplace\/listings\/([^/]+)$/);
    if (listingEditMatch && method === "PUT") {
      const lid = listingEditMatch[1];
      const b = await request.json();
      await env.DB.prepare(
        `UPDATE listings SET title=?,description=?,price=?,condition=?,category=?,seller_name=?,seller_contact=?,image_url=?,status=? WHERE id=?`
      ).bind(b.title, b.description ?? null, b.price, b.condition ?? null, b.category ?? null, b.seller_name ?? null, b.seller_contact ?? null, b.image_url ?? null, b.status ?? "available", lid).run();
      return json(await env.DB.prepare("SELECT * FROM listings WHERE id=?").bind(lid).first());
    }

    // DELETE /marketplace/listings/:id
    if (listingEditMatch && method === "DELETE") {
      await env.DB.prepare("UPDATE listings SET status='deleted' WHERE id=?").bind(listingEditMatch[1]).run();
      return json({ ok: true });
    }
    if (method === "GET" && path === "/debug/membership-check") {
      const email = (url.searchParams.get("email") ?? "").trim().toLowerCase();
      const phone = url.searchParams.get("phone") ?? "";
      const p = normalizePhone(phone);
      let byEmail = [];
      if (email) {
        const { results } = await env.DB.prepare(`SELECT c.*, m.id as m_id, m.status as m_status, m.client_id as m_client_id, m.household_id as m_household_id FROM clients c ${MEMBERSHIP_JOIN} WHERE trim(lower(c.email)) = ?`).bind(email).all();
        byEmail = results;
      }
      let byPhone = [];
      if (!byEmail.length && p) {
        const { results } = await env.DB.prepare(`SELECT c.*, m.id as m_id, m.status as m_status, m.client_id as m_client_id, m.household_id as m_household_id FROM clients c ${MEMBERSHIP_JOIN}`).all();
        byPhone = results.filter((c) => normalizePhone(c.phone) === p);
      }
      const allMatches = byEmail.length ? byEmail : byPhone;
      const matched = allMatches[0] ?? null;
      const allMembershipsForClient = matched
        ? (await env.DB.prepare("SELECT * FROM memberships WHERE client_id = ? OR household_id = ?").bind(matched.id, matched.household_id ?? "").all()).results
        : [];
      const isMember = await isActiveMember(email, phone, env);
      return json({
        query: { email, normalized_phone: p },
        matched_via: byEmail.length ? "email" : byPhone.length ? "phone" : "none",
        duplicate_client_count: allMatches.length,
        all_matching_clients: allMatches,
        matched_client: matched,
        all_memberships_for_this_client_or_household: allMembershipsForClient,
        isActiveMember_result: isMember
      });
    }
    if (method === "GET" && path === "/debug/duplicate-clients") {
      const { results: clients } = await env.DB.prepare(`
        SELECT c.id, c.first_name, c.last_name, c.email, c.phone, c.lead_status,
               c.household_id, m.status as membership_status, m.id as membership_id
        FROM clients c
        ${MEMBERSHIP_JOIN}
        ORDER BY c.last_name, c.first_name
      `).all();
      const byEmail = /* @__PURE__ */ new Map();
      const byPhone = /* @__PURE__ */ new Map();
      for (const c of clients) {
        const e = (c.email ?? "").trim().toLowerCase();
        if (e) {
          if (!byEmail.has(e)) byEmail.set(e, []);
          byEmail.get(e).push(c);
        }
        const p = normalizePhone(c.phone);
        if (p) {
          if (!byPhone.has(p)) byPhone.set(p, []);
          byPhone.get(p).push(c);
        }
      }
      const dupGroups = [];
      const seenIds = /* @__PURE__ */ new Set();
      for (const [key, group] of byEmail) {
        if (group.length > 1) {
          dupGroups.push({ matched_on: "email", value: key, clients: group });
          group.forEach((c) => seenIds.add(c.id));
        }
      }
      for (const [key, group] of byPhone) {
        if (group.length > 1 && !group.every((c) => seenIds.has(c.id))) {
          dupGroups.push({ matched_on: "phone", value: key, clients: group });
        }
      }
      const noActiveMembershipButHasDuplicate = dupGroups.filter(
        (g) => g.clients.some((c) => c.membership_status === "active") && g.clients.some((c) => c.membership_status !== "active")
      );
      return json({
        total_clients: clients.length,
        duplicate_groups_found: dupGroups.length,
        duplicate_groups: dupGroups,
        groups_with_a_silently_broken_member: noActiveMembershipButHasDuplicate
      });
    }
    if (method === "GET" && path === "/calendar/events") {
      const date = url.searchParams.get("date");
      if (!date) return err("date required");
      const noon = new Date(`${date}T12:00:00Z`);
      const chiHour = parseInt(noon.toLocaleString('en-US', { timeZone: 'America/Chicago', hour: '2-digit', hour12: false }));
      const offsetHours = 12 - chiHour;
      const timeMinMs = new Date(`${date}T00:00:00Z`).getTime() + offsetHours * 3600 * 1000;
      const timeMin = encodeURIComponent(new Date(timeMinMs).toISOString());
      const timeMax = encodeURIComponent(new Date(timeMinMs + 24 * 3600 * 1000).toISOString());
      let token;
      try { token = await getGCalToken(env); } catch(e) { return err("GCal auth failed", 500); }
      const results = await Promise.all(
        Object.entries(GCAL_CALENDARS).map(async ([cage, calId]) => {
          const res = await fetch(
            `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events?timeMin=${timeMin}&timeMax=${timeMax}&singleEvents=true&orderBy=startTime`,
            { headers: { Authorization: `Bearer ${token}` } }
          );
          if (!res.ok) return [];
          const data = await res.json();
          return (data.items ?? []).map(e => ({
            cage,
            cageLabel: CAGE_LABEL[cage],
            id: e.id,
            summary: e.summary ?? "",
            start: e.start?.dateTime ?? e.start?.date ?? null,
            end: e.end?.dateTime ?? e.end?.date ?? null,
          }));
        })
      );
      return json(results.flat());
    }
    if (method === "GET" && path === "/households") {
      const search = url.searchParams.get("search") ?? "";
      let q = `SELECT h.*, COUNT(c.id) as member_count FROM households h LEFT JOIN clients c ON c.household_id = h.id`;
      const params = [];
      if (search) { q += ` WHERE h.name LIKE ?`; params.push(`%${search}%`); }
      q += ` GROUP BY h.id ORDER BY h.name`;
      const stmt = params.length ? env.DB.prepare(q).bind(...params) : env.DB.prepare(q);
      const { results } = await stmt.all();
      return json(results);
    }
    if (method === "POST" && path === "/households") {
      const b = await request.json();
      const id = uuid();
      await env.DB.prepare("INSERT INTO households (id,name,notes) VALUES (?,?,?)").bind(id, b.name, b.notes ?? null).run();
      return json(await env.DB.prepare("SELECT * FROM households WHERE id = ?").bind(id).first(), 201);
    }
    const householdMatch = path.match(/^\/households\/([^/]+)$/);
    if (householdMatch) {
      const hid = householdMatch[1];
      if (method === "GET") {
        const household = await env.DB.prepare("SELECT * FROM households WHERE id = ?").bind(hid).first();
        if (!household) return err("Household not found", 404);
        const { results: members } = await env.DB.prepare(
          `SELECT c.*, m.type as membership_type, m.status as membership_status,
                  m.renewal_date, m.amount_due, m.amount_paid, m.custom_price, m.id as membership_id
           FROM clients c
           ${MEMBERSHIP_JOIN}
           WHERE c.household_id = ? ORDER BY c.household_role DESC, c.first_name`
        ).bind(hid).all();
        members.forEach(r => { if (r.membership_id) r.amount_due = computeMembershipDue({ custom_price: r.custom_price, type: r.membership_type, renewal_date: r.renewal_date, status: r.membership_status, square_subscription_id: r.square_subscription_id }); });
        const membership = await env.DB.prepare(
          "SELECT * FROM memberships WHERE household_id = ? ORDER BY (status = 'active') DESC, created_at DESC LIMIT 1"
        ).bind(hid).first();
        if (membership) membership.amount_due = computeMembershipDue(membership);
        return json({ ...household, members, membership: membership ?? null });
      }
      if (method === "PUT") {
        const b = await request.json();
        await env.DB.prepare("UPDATE households SET name=?,notes=? WHERE id=?").bind(b.name, b.notes ?? null, hid).run();
        return json(await env.DB.prepare("SELECT * FROM households WHERE id = ?").bind(hid).first());
      }
      if (method === "DELETE") {
        await env.DB.prepare("UPDATE clients SET household_id=NULL, household_role=NULL WHERE household_id=?").bind(hid).run();
        await env.DB.prepare("DELETE FROM households WHERE id=?").bind(hid).run();
        return json({ ok: true });
      }
    }
    const householdMemMatch = path.match(/^\/households\/([^/]+)\/memberships$/);
    if (householdMemMatch && method === "POST") {
      const hid = householdMemMatch[1];
      const b = await request.json();
      const id = uuid();
      const price = MEMBERSHIP_PRICES[b.type] ?? 0;
      const amountDue = Math.max(0, price - (b.amount_paid ?? 0));
      await env.DB.prepare(
        "INSERT INTO memberships (id,household_id,client_id,type,start_date,renewal_date,amount_paid,amount_due,status,notes) VALUES (?,?,NULL,?,?,?,?,?,?,?)"
      ).bind(id, hid, b.type, b.start_date ?? null, b.renewal_date ?? null, b.amount_paid ?? 0, amountDue, b.status ?? "active", b.notes ?? null).run();
      return json(await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(id).first(), 201);
    }
    if (method === "GET" && path === "/clients") {
      const search = url.searchParams.get("search") ?? "";
      const status = url.searchParams.get("status") ?? "";
      let q = `
        SELECT c.*, h.name as household_name,
          m.type as membership_type, m.status as membership_status,
          m.start_date as membership_start_date,
          m.renewal_date, m.amount_due, m.amount_paid, m.custom_price, m.id as membership_id,
          m.square_subscription_id
        FROM clients c
        LEFT JOIN households h ON h.id = c.household_id
        ${MEMBERSHIP_JOIN}
      `;
      const params = [];
      const where = [];
      if (search) {
        where.push(`(c.first_name LIKE ? OR c.last_name LIKE ? OR c.email LIKE ? OR c.current_team LIKE ? OR h.name LIKE ?)`);
        const s = `%${search}%`;
        params.push(s, s, s, s, s);
      }
      if (status) { where.push(`m.status = ?`); params.push(status); }
      if (where.length) q += ` WHERE ${where.join(" AND ")}`;
      q += ` ORDER BY c.last_name, c.first_name`;
      const stmt = params.length ? env.DB.prepare(q).bind(...params) : env.DB.prepare(q);
      const { results } = await stmt.all();
      results.forEach(r => { if (r.membership_id) r.amount_due = computeMembershipDue({ custom_price: r.custom_price, type: r.membership_type, renewal_date: r.renewal_date, status: r.membership_status, square_subscription_id: r.square_subscription_id }); });
      return json(results);
    }
    if (method === "GET" && path === "/leads") {
      const { results } = await env.DB.prepare(`
        SELECT * FROM clients
        WHERE lead_status IN ('lead','contacted')
        ORDER BY created_at DESC
      `).all();
      return json(results);
    }
    if (method === "POST" && path === "/clients") {
      const b = await request.json();
      const email = (b.email ?? "").trim().toLowerCase();
      if (email) {
        const existing = await env.DB.prepare("SELECT id, lead_status FROM clients WHERE trim(lower(email)) = ?").bind(email).first();
        if (existing) {
          if (existing.lead_status !== "lead") {
            return err(`A client with this email already exists (id ${existing.id}). Edit that client instead of creating a duplicate.`, 409);
          }
          const accessCode = (b.access_code ?? "").trim() || null;
          if (accessCode) await assertAccessCodeAvailable(accessCode, env, existing.id);
          await env.DB.prepare(`
            UPDATE clients SET first_name=?,last_name=?,email=?,phone=?,address=?,date_of_birth=?,
              current_team=?,years_playing=?,primary_position=?,secondary_position=?,
              emergency_contact_name=?,emergency_contact_phone=?,household_id=?,household_role=?,
              lead_status=?,inquiry_type=?,inquiry_notes=?,access_code=?
            WHERE id=?
          `).bind(
            b.first_name, b.last_name, b.email ?? null, b.phone ?? null,
            b.address ?? null, b.date_of_birth ?? null, b.current_team ?? null,
            b.years_playing ?? null, b.primary_position ?? null, b.secondary_position ?? null,
            b.emergency_contact_name ?? null, b.emergency_contact_phone ?? null,
            b.household_id ?? null, b.household_role ?? null,
            b.lead_status ?? null, b.inquiry_type ?? null, b.inquiry_notes ?? null, accessCode,
            existing.id
          ).run();
          return json(await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(existing.id).first());
        }
      }
      const id = uuid();
      const accessCode = (b.access_code ?? "").trim() || null;
      if (accessCode) await assertAccessCodeAvailable(accessCode, env, null);
      await env.DB.prepare(`
        INSERT INTO clients (id,first_name,last_name,email,phone,address,date_of_birth,
          current_team,years_playing,primary_position,secondary_position,
          emergency_contact_name,emergency_contact_phone,household_id,household_role,
          lead_status,inquiry_type,inquiry_notes,access_code)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        id, b.first_name, b.last_name, b.email ?? null, b.phone ?? null,
        b.address ?? null, b.date_of_birth ?? null, b.current_team ?? null,
        b.years_playing ?? null, b.primary_position ?? null, b.secondary_position ?? null,
        b.emergency_contact_name ?? null, b.emergency_contact_phone ?? null,
        b.household_id ?? null, b.household_role ?? null,
        b.lead_status ?? null, b.inquiry_type ?? null, b.inquiry_notes ?? null, accessCode
      ).run();
      return json(await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(id).first(), 201);
    }
    const setCodeMatch = path.match(/^\/clients\/([^/]+)\/access-code$/);
    if (setCodeMatch && method === "POST") {
      const cid = setCodeMatch[1];
      const client = await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(cid).first();
      if (!client) return err("Client not found", 404);
      if (client.access_code) return err("This client already has an access code and it cannot be changed", 409);
      const b = await request.json();
      const accessCode = (b.access_code ?? "").trim();
      if (!accessCode) return err("access_code is required");
      await assertAccessCodeAvailable(accessCode, env, cid);
      await env.DB.prepare("UPDATE clients SET access_code=? WHERE id=?").bind(accessCode, cid).run();
      return json(await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(cid).first());
    }
    const clientMatch = path.match(/^\/clients\/([^/]+)$/);
    if (clientMatch) {
      const clientId = clientMatch[1];
      if (method === "GET") {
        const client = await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(clientId).first();
        if (!client) return err("Client not found", 404);
        const membership = await env.DB.prepare(
          `SELECT * FROM memberships WHERE client_id = ? OR household_id = ? ORDER BY (status = 'active') DESC, created_at DESC LIMIT 1`
        ).bind(clientId, client.household_id ?? "").first();
        if (membership) membership.amount_due = computeMembershipDue(membership);
        const household = client.household_id
          ? await env.DB.prepare("SELECT * FROM households WHERE id = ?").bind(client.household_id).first()
          : null;
        let householdMembers = [];
        if (client.household_id) {
          const r = await env.DB.prepare(
            "SELECT id,first_name,last_name,household_role,email,phone FROM clients WHERE household_id = ? ORDER BY household_role DESC, first_name"
          ).bind(client.household_id).all();
          householdMembers = r.results;
        }
        return json({ ...client, membership: membership ?? null, household, householdMembers });
      }
      if (method === "PUT") {
        const b = await request.json();
        await env.DB.prepare(`
          UPDATE clients SET first_name=?,last_name=?,email=?,phone=?,address=?,date_of_birth=?,
            current_team=?,years_playing=?,primary_position=?,secondary_position=?,
            emergency_contact_name=?,emergency_contact_phone=?,household_id=?,household_role=?,
            lead_status=?,inquiry_type=?,inquiry_notes=?
          WHERE id=?
        `).bind(
          b.first_name, b.last_name, b.email ?? null, b.phone ?? null,
          b.address ?? null, b.date_of_birth ?? null, b.current_team ?? null,
          b.years_playing ?? null, b.primary_position ?? null, b.secondary_position ?? null,
          b.emergency_contact_name ?? null, b.emergency_contact_phone ?? null,
          b.household_id ?? null, b.household_role ?? null,
          b.lead_status ?? null, b.inquiry_type ?? null, b.inquiry_notes ?? null,
          clientId
        ).run();
        return json(await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(clientId).first());
      }
      if (method === "DELETE") {
        await env.DB.prepare("DELETE FROM payments WHERE client_id = ?").bind(clientId).run();
        await env.DB.prepare("DELETE FROM memberships WHERE client_id = ?").bind(clientId).run();
        await env.DB.prepare("DELETE FROM clients WHERE id = ?").bind(clientId).run();
        return json({ ok: true });
      }
    }
    const membershipMatch = path.match(/^\/clients\/([^/]+)\/memberships$/);
    if (membershipMatch && method === "POST") {
      const clientId = membershipMatch[1];
      const b = await request.json();
      const id = uuid();
      const price = MEMBERSHIP_PRICES[b.type] ?? 0;
      const amountDue = Math.max(0, price - (b.amount_paid ?? 0));
      await env.DB.prepare(
        "INSERT INTO memberships (id,client_id,type,start_date,renewal_date,amount_paid,amount_due,status,notes) VALUES (?,?,?,?,?,?,?,?,?)"
      ).bind(id, clientId, b.type, b.start_date ?? null, b.renewal_date ?? null, b.amount_paid ?? 0, amountDue, b.status ?? "active", b.notes ?? null).run();
      return json(await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(id).first(), 201);
    }
    const cancelSubMatch = path.match(/^\/memberships\/([^/]+)\/cancel-subscription$/);
    if (cancelSubMatch && method === "POST") {
      const mid = cancelSubMatch[1];
      try {
        const m = await env.DB.prepare("SELECT * FROM memberships WHERE id=?").bind(mid).first();
        if (!m) return err("Membership not found", 404);
        if (!m.square_subscription_id) return err("No active subscription to cancel", 400);
        const res = await fetch(`${squareBase(env)}/v2/subscriptions/${m.square_subscription_id}/cancel`, {
          method: "POST",
          headers: { "Authorization": `Bearer ${squareToken(env)}`, "Content-Type": "application/json", "Square-Version": "2024-01-18" }
        });
        if (!res.ok) return err(`Square cancel error ${res.status}: ${await res.text()}`, 502);
        await env.DB.prepare("UPDATE memberships SET status='expired', square_subscription_id=NULL WHERE id=?").bind(mid).run();
        return json({ ok: true });
      } catch(e) {
        return err(e.message || "Failed to cancel subscription", 500);
      }
    }
    const markPaidMatch = path.match(/^\/memberships\/([^/]+)\/mark-paid$/);
    if (markPaidMatch && method === "POST") {
      const mid = markPaidMatch[1];
      const m = await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(mid).first();
      if (!m) return err("Membership not found", 404);
      const price = m.custom_price ?? MEMBERSHIP_PRICES[m.type] ?? 0;
      const prevRenewal = m.renewal_date ? new Date(m.renewal_date) : new Date();
      prevRenewal.setFullYear(prevRenewal.getFullYear() + 1);
      const nextRenewal = prevRenewal.toISOString().slice(0, 10);
      await env.DB.prepare(
        "UPDATE memberships SET amount_paid=?, amount_due=0, renewal_date=?, status='active' WHERE id=?"
      ).bind(price, nextRenewal, mid).run();
      return json(await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(mid).first());
    }
    const renewalLinkMatch = path.match(/^\/memberships\/([^/]+)\/renewal-link$/);
    if (renewalLinkMatch && method === "POST") {
      const mid = renewalLinkMatch[1];
      const m = await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(mid).first();
      if (!m) return err("Membership not found", 404);
      const client = m.client_id
        ? await env.DB.prepare("SELECT * FROM clients WHERE id = ?").bind(m.client_id).first()
        : await env.DB.prepare("SELECT * FROM clients WHERE household_id = ? AND household_role = 'contact'").bind(m.household_id).first();
      if (!client) return err("Could not find a client to bill for this membership", 404);
      const isMonthly = !!m.square_subscription_id;
      const isDeclined = m.status === "declined";
      const price = m.custom_price ?? (isMonthly ? (m.amount_paid || (m.type === "family_3plus" ? 60 : 40)) : MEMBERSHIP_PRICES[m.type] ?? 0);
      const planLabel = MEMBERSHIP_TYPE_LABEL[m.type] ?? m.type;
      const linkOpts = {
        phone: client.phone ?? null,
        productName: isDeclined ? `Nitro Sports Academy — Monthly Membership Payment` : null
      };
      const link = await createMembershipPaymentLink(mid, planLabel, price, client.email, env, linkOpts);
      await env.DB.prepare("UPDATE memberships SET pending_renewal_order_id=? WHERE id=?").bind(link.orderId, mid).run();
      const firstName = client.first_name ?? "there";
      const emailSubject = isDeclined
        ? `Action needed: payment failed for your Nitro Sports Academy membership`
        : `Time to renew your Nitro Sports Academy membership`;
      const emailBody = isDeclined
        ? `Hi ${firstName},\n\nWe weren't able to process your monthly membership payment of $${price.toFixed(2)} — your card on file was declined.\n\nNo worries! You can update your payment info and complete the charge securely here:\n${link.url}\n\nIf you have any questions or need help, just reply to this email or text Pedro at (615) 870-8077.\n\n- Pedro\nNitro Sports Academy`
        : `Hi ${firstName},\n\nYour ${planLabel} membership ($${price.toFixed(2)}) is due for renewal. You can pay securely here:\n${link.url}\n\nOnce paid, your access stays active without any interruption. Let us know if you have any questions!\n\n- Pedro\nNitro Sports Academy`;
      const textBody = isDeclined
        ? `Hi ${firstName}, this is Pedro at Nitro Sports Academy. Your monthly membership payment of $${price.toFixed(2)} didn't go through. Use this link to update your payment and get squared away: ${link.url}`
        : `Hi ${firstName}, this is Pedro at Nitro Sports Academy. Your ${planLabel} membership ($${price.toFixed(2)}) is due for renewal. Pay here to keep your access active: ${link.url}`;
      return json({
        url: link.url,
        order_id: link.orderId,
        client_name: `${client.first_name} ${client.last_name}`,
        client_email: client.email,
        client_phone: client.phone,
        price,
        plan_label: planLabel,
        email_subject: emailSubject,
        email_body: emailBody,
        text_body: textBody
      });
    }
    const sendPaymentSmsMatch = path.match(/^\/memberships\/([^/]+)\/send-payment-sms$/);
    if (sendPaymentSmsMatch && method === "POST") {
      const mid = sendPaymentSmsMatch[1];
      const { phone, text_body } = await request.json();
      if (!phone || !text_body) return err("phone and text_body are required");
      await sendSMS(env, phone, text_body);
      return json({ ok: true });
    }
    const sendRenewalEmailMatch = path.match(/^\/memberships\/([^/]+)\/send-renewal-email$/);
    if (sendRenewalEmailMatch && method === "POST") {
      const mid = sendRenewalEmailMatch[1];
      const { to, subject, body } = await request.json();
      if (!to || !subject || !body) return err("to, subject, and body are required");
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: "Nitro Sports Academy <noreply@nitrosportsacademy.com>",
          reply_to: ["coach.pedro.tn@gmail.com"],
          to: [to],
          bcc: ["nicholas.vastano@gmail.com"],
          subject,
          text: body,
        }),
      });
      if (!res.ok) return err(`Email error: ${await res.text()}`, 500);
      const sentAt = new Date().toISOString();
      await env.DB.prepare("UPDATE memberships SET last_renewal_email_sent=? WHERE id=?").bind(sentAt, mid).run();
      return json({ ok: true, sent_at: sentAt });
    }

    const membershipDeleteMatch = path.match(/^\/memberships\/([^/]+)$/);
    if (membershipDeleteMatch) {
      const mid = membershipDeleteMatch[1];
      if (method === "PUT") {
        const b = await request.json();
        const effectivePrice = b.custom_price != null ? b.custom_price : MEMBERSHIP_PRICES[b.type] ?? 0;
        const amountDue = Math.max(0, effectivePrice - (b.amount_paid ?? 0));
        await env.DB.prepare(`
          UPDATE memberships
          SET type=?, start_date=?, renewal_date=?, custom_price=?,
              amount_paid=?, amount_due=?, status=?, notes=?
          WHERE id=?
        `).bind(b.type, b.start_date ?? null, b.renewal_date ?? null, b.custom_price ?? null, b.amount_paid ?? 0, amountDue, b.status ?? "active", b.notes ?? null, mid).run();
        return json(await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(mid).first());
      }
      if (method === "DELETE") {
        await env.DB.prepare("DELETE FROM memberships WHERE id = ?").bind(mid).run();
        return json({ ok: true });
      }
    }
    const paymentDeleteMatch = path.match(/^\/payments\/([^/]+)$/);
    if (paymentDeleteMatch && method === "DELETE") {
      const pid = paymentDeleteMatch[1];
      const payment = await env.DB.prepare("SELECT * FROM payments WHERE id = ?").bind(pid).first();
      if (payment?.membership_id) {
        const m = await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(payment.membership_id).first();
        if (m) {
          const newPaid = Math.max(0, (m.amount_paid ?? 0) - payment.amount);
          const effectivePrice = m.custom_price ?? MEMBERSHIP_PRICES[m.type] ?? 0;
          const newDue = Math.max(0, effectivePrice - newPaid);
          await env.DB.prepare("UPDATE memberships SET amount_paid=?,amount_due=? WHERE id=?").bind(newPaid, newDue, payment.membership_id).run();
        }
      }
      await env.DB.prepare("DELETE FROM payments WHERE id = ?").bind(pid).run();
      return json({ ok: true });
    }
    // GET /clients/:id/cage-bookings — booking history for one client
    const cageBookingsMatch = path.match(/^\/clients\/([^/]+)\/cage-bookings$/);
    if (cageBookingsMatch && method === "GET") {
      const cid = cageBookingsMatch[1];
      const { results } = await env.DB.prepare(`
        SELECT id, date, time, cage_assigned, duration, status, payment_status, price, created_at
        FROM bookings
        WHERE client_id = ? AND booking_type = 'cage_request'
        ORDER BY date DESC, time DESC
      `).bind(cid).all();
      return json(results);
    }

    // GET /bookings/summary?range=week|month&date=YYYY-MM-DD — per-member booking counts
    if (path === "/bookings/summary" && method === "GET") {
      const range = url.searchParams.get("range") ?? "month";
      const dateParam = url.searchParams.get("date") ?? new Date().toISOString().slice(0, 10);
      const [y, mo, d] = dateParam.split("-").map(Number);
      let start, end;
      if (range === "week") {
        const base = new Date(Date.UTC(y, mo - 1, d));
        const day = base.getUTCDay();
        const mon = new Date(base); mon.setUTCDate(base.getUTCDate() - (day === 0 ? 6 : day - 1));
        const sun = new Date(mon); sun.setUTCDate(mon.getUTCDate() + 6);
        start = mon.toISOString().slice(0, 10);
        end = sun.toISOString().slice(0, 10);
      } else {
        start = `${y}-${String(mo).padStart(2,"0")}-01`;
        const lastDay = new Date(Date.UTC(y, mo, 0)).getUTCDate();
        end = `${y}-${String(mo).padStart(2,"0")}-${lastDay}`;
      }
      // Members — linked to a client record
      const { results: memberRows } = await env.DB.prepare(`
        SELECT
          b.client_id,
          c.first_name, c.last_name, c.email,
          'member' as booker_type,
          COUNT(*) as total_bookings,
          SUM(b.duration) as total_minutes,
          GROUP_CONCAT(b.cage_assigned || ':' || b.date || ':' || b.time, '|') as booking_detail
        FROM bookings b
        JOIN clients c ON c.id = b.client_id
        WHERE b.booking_type = 'cage_request'
          AND b.status IN ('confirmed','pending_payment')
          AND b.date >= ? AND b.date <= ?
          AND b.client_id IS NOT NULL
        GROUP BY b.client_id
        ORDER BY total_bookings DESC
      `).bind(start, end).all();
      // Unlinked bookings — client_id IS NULL; classify by whether email or full name matches a client record
      const { results: unlinkedRows } = await env.DB.prepare(`
        SELECT
          c.id as client_id,
          c.first_name, c.last_name, c.email,
          b.player_name, b.player_email,
          b.cage_assigned, b.date, b.time, b.duration
        FROM bookings b
        LEFT JOIN clients c ON (
          (b.player_email IS NOT NULL AND b.player_email != '' AND trim(lower(c.email)) = trim(lower(b.player_email)))
          OR (
            (b.player_email IS NULL OR b.player_email = '' OR trim(lower(c.email)) != trim(lower(b.player_email)))
            AND trim(lower(c.first_name || ' ' || c.last_name)) = trim(lower(b.player_name))
          )
        )
        WHERE b.booking_type = 'cage_request'
          AND b.status IN ('confirmed','pending_payment')
          AND b.date >= ? AND b.date <= ?
          AND b.client_id IS NULL
      `).bind(start, end).all();

      // Group unlinked rows — those with a matched client_id are members, rest are guests
      const unlinkedMap = new Map();
      for (const r of unlinkedRows) {
        const key = r.client_id ?? (r.player_email?.toLowerCase() ?? r.player_name);
        if (!unlinkedMap.has(key)) {
          unlinkedMap.set(key, {
            client_id: r.client_id ?? null,
            first_name: r.client_id ? r.first_name : r.player_name,
            last_name: r.client_id ? r.last_name : '',
            email: r.client_id ? r.email : r.player_email,
            booker_type: r.client_id ? 'member' : 'guest',
            total_bookings: 0,
            total_minutes: 0,
            booking_details: [],
          });
        }
        const entry = unlinkedMap.get(key);
        entry.total_bookings += 1;
        entry.total_minutes += (r.duration ?? 0);
        entry.booking_details.push(`${r.cage_assigned}:${r.date}:${r.time}`);
      }
      const unlinkedGrouped = [...unlinkedMap.values()].map(e => ({
        ...e,
        booking_detail: e.booking_details.join('|'),
      }));

      // Merge unlinked members into memberRows (add to existing or append)
      const memberMap = new Map(memberRows.map(r => [r.client_id, r]));
      for (const u of unlinkedGrouped) {
        if (u.booker_type === 'member' && u.client_id) {
          if (memberMap.has(u.client_id)) {
            const existing = memberMap.get(u.client_id);
            existing.total_bookings += u.total_bookings;
            existing.total_minutes += u.total_minutes;
            existing.booking_detail += (existing.booking_detail ? '|' : '') + u.booking_detail;
          } else {
            memberMap.set(u.client_id, u);
          }
        }
      }
      const guestRows = unlinkedGrouped.filter(u => u.booker_type === 'guest');
      const rows = [...memberMap.values(), ...guestRows].sort((a, b) => b.total_bookings - a.total_bookings);
      return json({ range, start, end, rows });
    }

    const paymentsMatch = path.match(/^\/clients\/([^/]+)\/payments$/);
    if (paymentsMatch) {
      const clientId = paymentsMatch[1];
      if (method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT * FROM payments WHERE client_id = ? ORDER BY date DESC"
        ).bind(clientId).all();
        // Also pull Square payments for this client
        const clientRow = await env.DB.prepare(
          "SELECT c.square_customer_id, m.square_order_id, m.pending_renewal_order_id, m.square_subscription_id FROM clients c LEFT JOIN memberships m ON m.client_id = c.id WHERE c.id = ? ORDER BY m.created_at DESC LIMIT 1"
        ).bind(clientId).first();
        let squarePayments = [];
        // Subscription members: fetch by customer_id (recurring billing, no fixed order_id per charge)
        if (clientRow?.square_subscription_id && clientRow?.square_customer_id) {
          try {
            const sqRes = await fetch(`${squareBase(env)}/v2/payments?customer_id=${clientRow.square_customer_id}&sort_order=DESC&limit=50`, {
              headers: { "Authorization": `Bearer ${squareToken(env)}`, "Square-Version": "2024-01-18" }
            });
            if (sqRes.ok) {
              const sqData = await sqRes.json();
              squarePayments = (sqData.payments ?? [])
                .filter(p => ["COMPLETED", "FAILED"].includes(p.status))
                .map(p => ({
                  id: `sq_${p.id}`,
                  client_id: clientId,
                  amount: (p.amount_money?.amount ?? 0) / 100,
                  date: p.created_at?.slice(0, 10) ?? null,
                  method: "square",
                  notes: p.status === "FAILED" ? "Payment failed" : "Square subscription payment",
                  venmo_reference: null,
                  source: "square",
                  payment_status: p.status
                }));
            }
          } catch(e) { console.error("Square payments fetch error:", e.message); }
        }
        // Annual members: synthesize a payment row from the membership record itself
        // (Square order_id can be shared with cage bookings so we avoid the API)
        if (!clientRow?.square_subscription_id) {
          const memberships = await env.DB.prepare(
            "SELECT id, amount_paid, start_date, promo_code FROM memberships WHERE client_id = ? AND amount_paid > 0 ORDER BY start_date DESC"
          ).bind(clientId).all();
          for (const m of memberships.results ?? []) {
            const syntheticId = `mem_${m.id}`;
            if (!squarePayments.some(sp => sp.id === syntheticId) && !results.some(r => r.date === m.start_date && Math.abs((r.amount ?? 0) - m.amount_paid) < 0.01)) {
              squarePayments.push({
                id: syntheticId,
                client_id: clientId,
                amount: m.amount_paid,
                date: m.start_date,
                method: "square",
                notes: m.promo_code ? `Membership payment (promo: ${m.promo_code})` : "Membership payment",
                venmo_reference: null,
                source: "square",
                payment_status: "COMPLETED"
              });
            }
          }
        }
        // Merge, deduplicate by date+amount, local records take precedence
        const merged = [...results];
        for (const sp of squarePayments) {
          const alreadyRecorded = results.some(r => r.date === sp.date && Math.abs((r.amount ?? 0) - sp.amount) < 0.01);
          if (!alreadyRecorded) merged.push(sp);
        }
        merged.sort((a, b) => (b.date ?? '').localeCompare(a.date ?? ''));
        return json(merged);
      }
      if (method === "POST") {
        const b = await request.json();
        const id = uuid();
        await env.DB.prepare(
          "INSERT INTO payments (id,client_id,membership_id,amount,date,method,venmo_reference,notes) VALUES (?,?,?,?,?,?,?,?)"
        ).bind(id, clientId, b.membership_id ?? null, b.amount, b.date, b.method ?? "venmo", b.venmo_reference ?? null, b.notes ?? null).run();
        if (b.membership_id) {
          const m = await env.DB.prepare("SELECT * FROM memberships WHERE id = ?").bind(b.membership_id).first();
          if (m) {
            const newPaid = (m.amount_paid ?? 0) + b.amount;
            const effectivePrice = m.custom_price ?? MEMBERSHIP_PRICES[m.type] ?? 0;
            const newDue = Math.max(0, effectivePrice - newPaid);
            await env.DB.prepare("UPDATE memberships SET amount_paid=?,amount_due=?,status=? WHERE id=?").bind(newPaid, newDue, newDue <= 0 ? "active" : m.status, b.membership_id).run();
          }
        }
        return json(await env.DB.prepare("SELECT * FROM payments WHERE id = ?").bind(id).first(), 201);
      }
    }
    if (method === "GET" && path === "/renewals/upcoming") {
      const days = parseInt(url.searchParams.get("days") ?? "30");
      const cutoff = new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
      // Include: renewals due within window OR any active membership with a balance due
      const { results: individual } = await env.DB.prepare(`
        SELECT c.id, c.first_name, c.last_name, c.email, c.phone,
               m.id as membership_id, m.type, m.renewal_date, m.amount_due, m.custom_price, m.status,
               m.last_renewal_email_sent,
               NULL as household_id, NULL as household_name
        FROM clients c JOIN memberships m ON m.client_id = c.id
        WHERE m.status = 'active'
          AND (m.renewal_date <= ? OR m.amount_due > 0)
          AND m.id = (SELECT id FROM memberships WHERE client_id = c.id ORDER BY created_at DESC LIMIT 1)
      `).bind(cutoff).all();
      const { results: household } = await env.DB.prepare(`
        SELECT c.id, c.first_name, c.last_name, c.email, c.phone,
               m.id as membership_id, m.type, m.renewal_date, m.amount_due, m.custom_price, m.status,
               m.last_renewal_email_sent,
               h.id as household_id, h.name as household_name
        FROM memberships m
        JOIN households h ON h.id = m.household_id
        JOIN clients c ON c.household_id = h.id AND c.household_role = 'contact'
        WHERE m.status = 'active'
          AND (m.renewal_date <= ? OR m.amount_due > 0)
          AND m.id = (SELECT id FROM memberships WHERE household_id = h.id ORDER BY created_at DESC LIMIT 1)
      `).bind(cutoff).all();
      const seen = new Set();
      const all = [...individual, ...household]
        .filter(r => { if (seen.has(r.membership_id)) return false; seen.add(r.membership_id); return true; })
        .sort((a, b) => (a.renewal_date ?? '').localeCompare(b.renewal_date ?? ''));
      all.forEach(r => { r.amount_due = computeMembershipDue(r); });
      return json(all);
    }
    if (method === "GET" && path === "/waivers") {
      const { results } = await env.DB.prepare(`SELECT * FROM waivers ORDER BY signed_at DESC`).all();
      return json(results);
    }
    const waiverDelMatch = path.match(/^\/waivers\/([^/]+)$/);
    if (waiverDelMatch && method === "DELETE") {
      await env.DB.prepare("DELETE FROM waivers WHERE id=?").bind(waiverDelMatch[1]).run();
      return json({ ok: true });
    }
    if (method === "GET" && path === "/bookings") {
      const status = url.searchParams.get("status") ?? "";
      const date = url.searchParams.get("date") ?? "";
      const type = url.searchParams.get("type") ?? "";
      let q = `SELECT * FROM bookings WHERE 1=1`;
      const params = [];
      if (status) { q += ` AND status=?`; params.push(status); }
      if (date) { q += ` AND date=?`; params.push(date); }
      if (type) { q += ` AND booking_type=?`; params.push(type); }
      q += ` ORDER BY date ASC, time ASC, created_at ASC`;
      const stmt = params.length ? env.DB.prepare(q).bind(...params) : env.DB.prepare(q);
      const { results } = await stmt.all();
      return json(results);
    }
    const bookingApproveMatch = path.match(/^\/bookings\/([^/]+)\/approve$/);
    if (bookingApproveMatch && method === "PUT") {
      const bid = bookingApproveMatch[1];
      const booking = await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first();
      if (!booking) return err("Booking not found", 404);
      if (booking.status === "confirmed") return err("Already confirmed");
      const isCageRequest = booking.booking_type === "cage_request";
      const cage = isCageRequest ? booking.cage_assigned : await pickCage(env.DB, booking.date, booking.time, booking.discipline);
      const calId = GCAL_CALENDARS[cage];
      let eventId = null;
      try {
        const token = await getGCalToken(env);
        const evt = isCageRequest
          ? await createScheduleCalendarEvent(token, calId, { ...booking, cage_assigned: cage })
          : await createCalendarEvent(token, calId, { ...booking, cage_assigned: cage });
        eventId = evt.id;
      } catch(e) { console.error("GCal create error:", e.message); }
      await env.DB.prepare(`UPDATE bookings SET status='confirmed', cage_assigned=?, gcal_event_id=? WHERE id=?`).bind(cage, eventId, bid).run();
      return json(await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first());
    }
    const confirmPaymentMatch = path.match(/^\/bookings\/([^/]+)\/confirm-payment$/);
    if (confirmPaymentMatch && method === "PUT") {
      const bid = confirmPaymentMatch[1];
      const booking = await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first();
      if (!booking) return err("Booking not found", 404);
      if (booking.status !== "pending_payment") return err("Booking is not awaiting payment");
      let gcalEventId = null;
      try {
        const token = await getGCalToken(env);
        const calId = GCAL_CALENDARS[booking.cage_assigned];
        const evt = await createScheduleCalendarEvent(token, calId, booking);
        gcalEventId = evt.id;
      } catch(e) { console.error("GCal create error:", e.message); }
      await env.DB.prepare(`UPDATE bookings SET status='confirmed', payment_status='paid', gcal_event_id=? WHERE id=?`).bind(gcalEventId, bid).run();
      const updated = await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first();
      if (updated.player_email) {
        try { await sendAutoConfirmedEmail({ ...updated, cage: updated.cage_assigned }, bid, env); } catch(e) { console.error("Player confirmation email error:", e.message); }
      }
      return json(updated);
    }
    const declineMatch = path.match(/^\/bookings\/([^/]+)\/decline$/);
    if (declineMatch && method === "PUT") {
      const bid = declineMatch[1];
      const booking = await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first();
      if (booking?.player_email) {
        try { await sendCancellationEmail(booking, env); } catch(e) { console.error("Cancellation email error:", e.message); }
      }
      await env.DB.prepare(`UPDATE bookings SET status='declined' WHERE id=?`).bind(bid).run();
      return json(await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first());
    }
    const bookingDelMatch = path.match(/^\/bookings\/([^/]+)$/);
    if (bookingDelMatch && method === "DELETE") {
      const bid = bookingDelMatch[1];
      const booking = await env.DB.prepare("SELECT * FROM bookings WHERE id=?").bind(bid).first();
      if (!booking) return err("Booking not found", 404);
      if (booking.player_email && booking.status === "confirmed") {
        try { await sendCancellationEmail(booking, env); } catch(e) { console.error("Cancellation email error:", e.message); }
      }
      if (booking.gcal_event_id && booking.cage_assigned) {
        try {
          const token = await getGCalToken(env);
          await deleteCalendarEvent(token, GCAL_CALENDARS[booking.cage_assigned], booking.gcal_event_id);
        } catch(e) { console.error("GCal delete error:", e.message); }
      }
      await env.DB.prepare("DELETE FROM bookings WHERE id=?").bind(bid).run();
      return json({ ok: true });
    }
    // GET /pending-lessons — list pending lessons (admin)
    if (method === "GET" && path === "/pending-lessons") {
      const { results } = await env.DB.prepare(
        "SELECT * FROM pending_lessons ORDER BY start_time DESC LIMIT 50"
      ).all();
      return json(results);
    }

    // POST /pending-lessons/:id/send-sms — manually trigger confirmation SMS (admin)
    const plSmsMatch = path.match(/^\/pending-lessons\/([^/]+)\/send-sms$/);
    if (plSmsMatch && method === "POST") {
      if (!isAuthenticated(request)) return err("Unauthorized", 401);
      const lesson = await env.DB.prepare("SELECT * FROM pending_lessons WHERE id=?").bind(plSmsMatch[1]).first();
      if (!lesson) return err("Lesson not found", 404);
      if (lesson.sms_sent) return err("SMS already sent for this lesson", 409);
      const pedroNum = "+16158708077";
      const timeStr = lesson.start_time
        ? new Date(lesson.start_time).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" })
        : "today";
      await sendSMS(env, pedroNum,
        `Did your ${timeStr} lesson with ${lesson.client_name} happen? Reply YES to deduct from their package or NO to skip.`
      );
      await env.DB.prepare("UPDATE pending_lessons SET sms_sent=1 WHERE id=?").bind(lesson.id).run();
      return json({ ok: true, message: `SMS sent to Pedro for ${lesson.client_name} at ${timeStr}` });
    }

    // POST /pitching-clinic/checkout — save registration + create Square payment link
    if (method === "POST" && path === "/pitching-clinic/checkout") {
      let body;
      try { body = await request.json(); } catch { return err("Invalid JSON"); }
      const { player_name, player_age, skill_level, current_team, heard_about,
              parent_name, phone, email } = body;
      if (!player_name || !parent_name || !email) return err("player_name, parent_name, and email are required");

      const id = crypto.randomUUID();
      const now = new Date().toISOString();

      // Build pre-populated buyer data
      const prePopulated = { buyer_email: email };
      if (phone) {
        const cleaned = phone.replace(/\D/g, "");
        if (cleaned.length === 10) prePopulated.buyer_phone_number = `+1${cleaned}`;
        else if (cleaned.length === 11) prePopulated.buyer_phone_number = `+${cleaned}`;
      }

      // Create Square payment link ($100)
      const sqRes = await fetch(`${squareBase(env)}/v2/online-checkout/payment-links`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${squareToken(env)}`,
          "Content-Type": "application/json",
          "Square-Version": "2024-01-18"
        },
        body: JSON.stringify({
          idempotency_key: id,
          quick_pay: {
            name: `Pitching Clinic — ${player_name} (Jan 23, 2027)`,
            price_money: { amount: 10000, currency: "USD" },
            location_id: squareLocationId(env)
          },
          checkout_options: {
            redirect_url: `https://nitrosportsacademy.com/pitching-clinic.html?payment=success&reg=${id}`
          },
          pre_populated_data: prePopulated
        })
      });
      if (!sqRes.ok) {
        const sqErr = await sqRes.text();
        console.error("Square checkout error:", sqErr);
        return err(`Payment setup failed: ${sqRes.status}`, 500);
      }
      const sqData = await sqRes.json();
      const checkoutUrl = sqData.payment_link.url;
      const orderId = sqData.payment_link.order_id;

      // Save registration with pending status
      await env.DB.prepare(
        `INSERT INTO clinic_registrations (id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status, square_order_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
      ).bind(id, player_name, player_age ?? "", skill_level ?? "", current_team ?? "", heard_about ?? "", parent_name, phone ?? "", email, orderId, now).run();

      // Forward to Google Apps Script webhook if configured
      if (env.CLINIC_SHEET_WEBHOOK) {
        const row = { id, player_name, player_age, skill_level, current_team, heard_about, parent_name, phone, email, payment_status: "pending", registered_at: now };
        await fetch(env.CLINIC_SHEET_WEBHOOK, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(row),
        }).catch(() => {});
      }

      return json({ ok: true, id, checkout_url: checkoutUrl });
    }

    // GET /pitching-clinic/registrations — admin list
    if (method === "GET" && path === "/pitching-clinic/registrations") {
      if (!isAuthenticated(request)) return err("Unauthorized", 401);
      const rows = await env.DB.prepare("SELECT * FROM clinic_registrations ORDER BY created_at DESC").all();
      return json(rows.results ?? []);
    }

    return err("Not found", 404);
  }
};
async function sendGuestFollowUpEmails(env) {
  // Find yesterday's date in CT
  const now = new Date();
  const ctOffset = -6 * 60;
  const ctNow = new Date(now.getTime() + (ctOffset - now.getTimezoneOffset()) * 60000);
  const yesterday = new Date(ctNow);
  yesterday.setDate(yesterday.getDate() - 1);
  const ymd = yesterday.toISOString().slice(0, 10);

  const { results: guests } = await env.DB.prepare(
    `SELECT * FROM bookings
     WHERE date = ? AND is_member = 0 AND status = 'confirmed'
       AND payment_status = 'paid' AND player_email IS NOT NULL
       AND followup_sent = 0`
  ).bind(ymd).all();

  for (const booking of (guests ?? [])) {
    const firstName = (booking.player_name ?? "").split(" ")[0] || "there";
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0d1826;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0d1826;padding:40px 20px;">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#0f1e35;border-radius:16px;overflow:hidden;max-width:560px;width:100%;">
  <tr><td style="background:#1e3a5f;padding:20px 32px;border-bottom:1px solid rgba(255,255,255,.07);">
    <p style="margin:0;color:#fff;font-size:15px;font-weight:900;text-transform:uppercase;letter-spacing:.08em;"><span style="color:#3b82f6;">NITRO</span> SPORTS ACADEMY</p>
  </td></tr>
  <tr><td style="padding:36px 32px 20px;">
    <p style="margin:0 0 8px;color:#94a3b8;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;">Thanks for visiting</p>
    <h1 style="margin:0 0 16px;color:#fff;font-size:26px;font-weight:900;line-height:1.2;">Great session yesterday,<br>${firstName}! ⚾</h1>
    <p style="margin:0;color:#94a3b8;font-size:15px;line-height:1.7;">It was great having you at Nitro Sports Academy. We hope you got some good work in — we'd love to see you back.</p>
  </td></tr>
  <tr><td style="padding:8px 32px 24px;">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#1e2f47;border-radius:14px;overflow:hidden;">
      <tr><td style="background:#3b82f6;padding:12px 20px;">
        <p style="margin:0;color:#fff;font-size:13px;font-weight:800;text-transform:uppercase;letter-spacing:.07em;">💡 Make every session count</p>
      </td></tr>
      <tr><td style="padding:20px;">
        <p style="margin:0 0 14px;color:#cbd5e1;font-size:14px;line-height:1.7;">Instead of paying per session, Nitro members get <strong style="color:#fff;">unlimited cage access</strong> — come in as often as you want, any open time slot, no booking fees.</p>
        <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:16px;">
          <tr>
            <td style="width:50%;padding:10px 12px;background:#162236;border-radius:8px 0 0 8px;border-right:1px solid #0d1826;">
              <p style="margin:0 0 4px;color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:.06em;font-weight:700;">Guest Rate</p>
              <p style="margin:0;color:#f87171;font-size:20px;font-weight:900;">$30</p>
              <p style="margin:0;color:#64748b;font-size:12px;">per 30-min session</p>
            </td>
            <td style="width:50%;padding:10px 12px;background:#162236;border-radius:0 8px 8px 0;">
              <p style="margin:0 0 4px;color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:.06em;font-weight:700;">Member Rate</p>
              <p style="margin:0;color:#4ade80;font-size:20px;font-weight:900;">$40<span style="font-size:13px;font-weight:600;">/mo</span></p>
              <p style="margin:0;color:#64748b;font-size:12px;">unlimited sessions</p>
            </td>
          </tr>
        </table>
        <p style="margin:0;color:#94a3b8;font-size:13px;line-height:1.6;">Train more than twice a month? A membership pays for itself. Plus you get priority booking and access to all three cages and the pitching lane.</p>
      </td></tr>
    </table>
  </td></tr>
  <tr><td style="padding:0 32px 12px;">
    <a href="https://nitrosportsacademy.com/membership" style="display:block;background:#3b82f6;color:#fff;text-decoration:none;font-size:15px;font-weight:800;text-transform:uppercase;letter-spacing:.06em;padding:16px 20px;border-radius:10px;text-align:center;">View Membership Options →</a>
  </td></tr>
  <tr><td style="padding:8px 32px 32px;">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#162236;border-radius:12px;">
      <tr><td style="padding:18px 20px;">
        <p style="margin:0 0 10px;color:#cbd5e1;font-size:14px;line-height:1.7;">Any questions about membership or what Nitro has to offer? Just reply to this email or text me directly — happy to help.</p>
        <p style="margin:0;color:#94a3b8;font-size:14px;">— Pedro Hernandez<br><span style="color:#64748b;font-size:13px;">Nitro Sports Academy · (615) 870-8077</span></p>
      </td></tr>
    </table>
  </td></tr>
  <tr><td style="padding:16px 32px;border-top:1px solid rgba(255,255,255,.06);text-align:center;">
    <p style="margin:0;color:#475569;font-size:12px;">Nitro Sports Academy · Spring Hill, TN<br><a href="https://nitrosportsacademy.com" style="color:#3b82f6;text-decoration:none;">nitrosportsacademy.com</a></p>
  </td></tr>
</table>
</td></tr></table>
</body></html>`;

    try {
      await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: "Pedro Hernandez <pedro@nitrosportsacademy.com>",
          reply_to: "coach.pedro.tn@gmail.com",
          to: [booking.player_email],
          cc: ["coach.pedro.tn@gmail.com"],
          bcc: ["nicholas.vastano@gmail.com"],
          subject: `Great session yesterday, ${firstName} — come back anytime ⚾`
        , html
        })
      });
      await env.DB.prepare("UPDATE bookings SET followup_sent=1 WHERE id=?").bind(booking.id).run();
      console.log(`Guest follow-up sent to ${booking.player_email} for booking ${booking.id}`);
    } catch(e) {
      console.error("Guest follow-up email error:", e.message);
    }
  }
}
__name(sendGuestFollowUpEmails, "sendGuestFollowUpEmails");

async function sendRenewalReport(env) {
  // Get yesterday's date in CT (UTC-6 standard, UTC-5 daylight)
  const now = new Date();
  const ctOffset = -6 * 60; // Use CST; close enough for daily reports
  const ctNow = new Date(now.getTime() + (ctOffset - now.getTimezoneOffset()) * 60000);
  const yesterday = new Date(ctNow);
  yesterday.setDate(yesterday.getDate() - 1);
  const ymd = yesterday.toISOString().slice(0, 10);

  // Get memberships with renewal_date = yesterday
  const expected = await env.DB.prepare(
    `SELECT c.name, c.email, m.plan, m.amount, m.square_customer_id, m.square_subscription_id
     FROM memberships m JOIN clients c ON c.id = m.client_id
     WHERE m.renewal_date = ? AND m.status = 'active'`
  ).bind(ymd).all();

  if (!expected.results?.length && true) {
    // Still send the report even if 0 expected, so they know it ran
  }

  // Query Square for payments from yesterday
  const startAt = `${ymd}T00:00:00.000Z`;
  const endAt = `${ymd}T23:59:59.999Z`;
  let squarePayments = [];
  try {
    const sqRes = await fetch(
      `${squareBase(env)}/v2/payments?begin_time=${startAt}&end_time=${endAt}&limit=200&sort_order=ASC`,
      { headers: { "Authorization": `Bearer ${squareToken(env)}`, "Square-Version": "2024-01-18" } }
    );
    const sqData = await sqRes.json();
    squarePayments = sqData.payments ?? [];
  } catch (e) {}

  // Build lookup: Square customer_id -> payments
  const squareByCustomer = {};
  for (const p of squarePayments) {
    if (!p.customer_id) continue;
    if (!squareByCustomer[p.customer_id]) squareByCustomer[p.customer_id] = [];
    squareByCustomer[p.customer_id].push(p);
  }

  // Match expected renewals to actual Square charges
  const matched = [];
  const missed = [];
  const squareCoveredIds = new Set();

  for (const m of (expected.results ?? [])) {
    const payments = squareByCustomer[m.square_customer_id] ?? [];
    // Find a completed payment matching roughly the expected amount
    const hit = payments.find(p =>
      p.status === "COMPLETED" &&
      Math.abs((p.amount_money?.amount ?? 0) / 100 - (m.amount ?? 0)) < 1
    );
    if (hit) {
      matched.push({ member: m, payment: hit });
      squareCoveredIds.add(hit.id);
    } else {
      missed.push(m);
    }
  }

  // Square payments from yesterday not tied to any expected renewal
  const unexpected = squarePayments.filter(
    p => p.status === "COMPLETED" && !squareCoveredIds.has(p.id)
  );

  // Build email HTML
  const fmt$ = cents => `$${(cents / 100).toFixed(2)}`;
  const matchedRows = matched.map(({ member, payment }) =>
    `<tr style="color:#22c55e">
      <td>${member.name}</td>
      <td>${member.plan}</td>
      <td>$${(member.amount ?? 0).toFixed(2)}</td>
      <td>${fmt$(payment.amount_money?.amount ?? 0)}</td>
      <td>✓ Charged</td>
    </tr>`
  ).join("");

  const missedRows = missed.map(m =>
    `<tr style="color:#ef4444">
      <td>${m.name}</td>
      <td>${m.plan}</td>
      <td>$${(m.amount ?? 0).toFixed(2)}</td>
      <td>—</td>
      <td>✗ Not found</td>
    </tr>`
  ).join("");

  const unexpectedRows = unexpected.map(p =>
    `<tr style="color:#f59e0b">
      <td colspan="2">${p.note ?? p.id}</td>
      <td>—</td>
      <td>${fmt$(p.amount_money?.amount ?? 0)}</td>
      <td>⚠ Unexpected</td>
    </tr>`
  ).join("");

  const totalExpected = (expected.results ?? []).reduce((s, m) => s + (m.amount ?? 0), 0);
  const totalCollected = matched.reduce((s, { payment }) => s + (payment.amount_money?.amount ?? 0) / 100, 0);

  const html = `
<div style="font-family:sans-serif;max-width:700px;margin:0 auto;background:#0f172a;color:#e2e8f0;padding:24px;border-radius:12px">
  <h2 style="color:#38bdf8;margin-top:0">Nitro Sports Academy — Renewal Report</h2>
  <p style="color:#94a3b8">${ymd}</p>

  <div style="display:flex;gap:16px;margin-bottom:24px">
    <div style="background:#1e293b;border-radius:8px;padding:16px;flex:1;text-align:center">
      <div style="font-size:28px;font-weight:700;color:#22c55e">${matched.length}</div>
      <div style="color:#94a3b8;font-size:13px">Charged Successfully</div>
    </div>
    <div style="background:#1e293b;border-radius:8px;padding:16px;flex:1;text-align:center">
      <div style="font-size:28px;font-weight:700;color:#ef4444">${missed.length}</div>
      <div style="color:#94a3b8;font-size:13px">Not Found in Square</div>
    </div>
    <div style="background:#1e293b;border-radius:8px;padding:16px;flex:1;text-align:center">
      <div style="font-size:28px;font-weight:700;color:#38bdf8">$${totalCollected.toFixed(2)}</div>
      <div style="color:#94a3b8;font-size:13px">Collected (Expected $${totalExpected.toFixed(2)})</div>
    </div>
  </div>

  ${(matched.length + missed.length) > 0 ? `
  <table style="width:100%;border-collapse:collapse;font-size:14px;margin-bottom:24px">
    <thead>
      <tr style="color:#94a3b8;border-bottom:1px solid #334155">
        <th style="text-align:left;padding:8px 4px">Member</th>
        <th style="text-align:left;padding:8px 4px">Plan</th>
        <th style="text-align:left;padding:8px 4px">Expected</th>
        <th style="text-align:left;padding:8px 4px">Actual</th>
        <th style="text-align:left;padding:8px 4px">Status</th>
      </tr>
    </thead>
    <tbody>
      ${matchedRows}
      ${missedRows}
    </tbody>
  </table>` : `<p style="color:#94a3b8">No renewals were expected for ${ymd}.</p>`}

  ${unexpected.length > 0 ? `
  <h3 style="color:#f59e0b;font-size:14px">Unexpected Square Charges (${ymd})</h3>
  <table style="width:100%;border-collapse:collapse;font-size:14px">
    <tbody>${unexpectedRows}</tbody>
  </table>` : ""}

  <p style="color:#475569;font-size:12px;margin-top:24px">Nitro CRM · Auto-generated daily at 8am CT</p>
</div>`;

  const subject = missed.length > 0
    ? `⚠ Renewal Report ${ymd} — ${missed.length} missed charge(s)`
    : `✓ Renewal Report ${ymd} — All ${matched.length} charges processed`;

  await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Nitro CRM <noreply@nitrosportsacademy.com>",
      to: ["nicholas.vastano@gmail.com"],
      bcc: ["coach.pedro.tn@gmail.com"],
      subject,
      html,
    }),
  });
}
__name(sendRenewalReport, "sendRenewalReport");

async function scheduled(event, env, ctx) {
  // Daily renewal reconciliation report at 8am CT (1pm UTC)
  if (event.cron === "0 13 * * *") {
    await sendRenewalReport(env);
    await sendGuestFollowUpEmails(env);
    return;
  }

  const pedroNumber = "+16158708077";
  const nowMs = Date.now();
  // Find lessons that ended in the last 15 minutes and haven't been SMSed yet
  const lessons = await env.DB.prepare(
    `SELECT * FROM pending_lessons
     WHERE status='pending' AND sms_sent=0
       AND end_time IS NOT NULL
       AND end_time <= datetime('now')
       AND end_time >= datetime('now', '-15 minutes')
     ORDER BY end_time ASC`
  ).all();
  for (const lesson of (lessons.results ?? [])) {
    const timeStr = lesson.start_time
      ? new Date(lesson.start_time).toLocaleTimeString("en-US", {
          hour: "numeric", minute: "2-digit", timeZone: "America/Chicago"
        })
      : "today";
    await sendSMS(env, pedroNumber,
      `Did your ${timeStr} lesson with ${lesson.client_name} happen? Reply YES to deduct from their package or NO to skip.`
    );
    await env.DB.prepare("UPDATE pending_lessons SET sms_sent=1 WHERE id=?").bind(lesson.id).run();
    // Only SMS one at a time to avoid reply ambiguity
    break;
  }
}
__name(scheduled, "scheduled");

export {
  src_default as default,
  scheduled
};
