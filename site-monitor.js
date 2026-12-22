'use strict';
// ناظر سایت امپراطور چرم — هر روز سایت را فقط «می‌خواند» و گزارش می‌دهد.
// فقط خواندن: هیچ فرمی ارسال نمی‌شود و چیزی ویرایش یا حذف نمی‌شود.
// تنها استثنا (اختیاری و پیش‌فرض خاموش): اگر SITE_USER و SITE_PASS بگذارید، برای تست ورود یک‌بار فرم ورود حساب آزمایشی فقط‌خواندنی ارسال می‌شود.
//
// تنظیمات (همه متغیر محیطی؛ هیچ رمزی در کد نیست):
//   SITE_URL            آدرس سایت (پیش‌فرض https://emperor-leather.weblines.ir)
//   SITE_PAGES          صفحه‌ها: هر خط «مسیر|کلمهٔ کلیدی|نام» (کلمه و نام اختیاری). جداکننده خط یا ;
//   SITE_SLOW_MS        آستانهٔ کندی (پیش‌فرض 3000)
//   SITE_REPORT_HOUR    ساعت گزارش روزانه به وقت تهران (پیش‌فرض 9)
//   SITE_CHECK_EVERY_MIN فاصلهٔ بررسی‌ها (پیش‌فرض 15)
//   MONITOR_KEY         کلید ناظر که از داخل پنل ساخته می‌شود (فقط تعداد سفارش‌ها و مشتریان را می‌خواند)
//   SITE_DOMAIN_CHECK=0 بررسی انقضای دامنه را خاموش می‌کند (برای دامنه weblines.ir خودکار خاموش است)
//   SITE_MONITOR=0      خاموش کردن کامل

const tls = require('tls');
const net = require('net');

const env = process.env;
const DEFAULT_PAGES = '/|امپراطور پنل|صفحهٔ اصلی پنل\n/api/v1/health||سلامت سرور'; // بدون کلمهٔ کلیدی تا هشدار اشتباه نسازد؛ با SITE_PAGES اضافه کنید
const clampInt = (v, lo, hi, d) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };

function readConfig() {
  const raw = (env.SITE_URL || 'https://emperor-leather.weblines.ir').trim().replace(/\/+$/, '');
  let url;
  try { url = new URL(raw); } catch (e) { return { error: 'SITE_URL نامعتبر است' }; }
  const insecureOk = env.SITE_ALLOW_INSECURE === '1'; // فقط برای تست
  if (url.protocol !== 'https:' && !(insecureOk && url.protocol === 'http:')) return { error: 'SITE_URL باید با https شروع شود' };
  if (!insecureOk && (/^(localhost|127\.|10\.|192\.168\.|169\.254\.)/.test(url.hostname) || net.isIP(url.hostname))) return { error: 'SITE_URL باید یک دامنهٔ عمومی باشد' };
  const pages = String(env.SITE_PAGES || DEFAULT_PAGES).split(/[;\n]+/).map(l => l.trim()).filter(Boolean).slice(0, 12).map(l => {
    const [path, keyword = '', name = ''] = l.split('|').map(s => s.trim());
    return { path: path.startsWith('/') ? path : `/${path}`, keyword, name: name || path };
  });
  return {
    base: url.origin, host: url.hostname, port: Number(url.port) || 443, pages,
    slowMs: clampInt(env.SITE_SLOW_MS, 500, 30000, 3000),
    reportHour: clampInt(env.SITE_REPORT_HOUR, 0, 23, 9),
    everyMin: clampInt(env.SITE_CHECK_EVERY_MIN, 5, 240, 15),
    sslWarnDays: clampInt(env.SITE_SSL_WARN_DAYS, 1, 90, 14), domainWarnDays: 30,
    key: String(env.MONITOR_KEY || '').trim(),
    domainCheck: env.SITE_DOMAIN_CHECK !== '0' && !/(^|\.)weblines\.ir$/.test(url.hostname),
  };
}

// ---------- بررسی‌ها ----------
async function checkPage(cfg, page) {
  const t0 = Date.now();
  const out = { target: page.path, kind: 'page', ok: false, status_code: null, ms: null, bytes: null, detail: '' };
  try {
    const res = await fetch(cfg.base + page.path, { redirect: 'follow', headers: { 'User-Agent': 'EmperorSiteMonitor/1.0', Accept: 'text/html' }, signal: AbortSignal.timeout(20000) });
    const body = (await res.text()).slice(0, 2_000_000);
    out.ms = Date.now() - t0; out.status_code = res.status; out.bytes = Buffer.byteLength(body);
    if (!res.ok) out.detail = `کد وضعیت ${res.status}`;
    else if (out.bytes < 500 && !page.path.startsWith('/api/')) out.detail = 'صفحه تقریباً خالی است';
    else if (page.keyword && !body.includes(page.keyword)) out.detail = `متن کلیدی «${page.keyword}» پیدا نشد`;
    else out.ok = true;
  } catch (e) {
    out.ms = Date.now() - t0;
    out.detail = e.name === 'TimeoutError' ? 'پاسخ نداد (۲۰ ثانیه)' : `خطای اتصال: ${String(e.cause?.code || e.message).slice(0, 80)}`;
  }
  return out;
}

function checkSsl(cfg) {
  return new Promise(resolve => {
    const out = { target: 'ssl', kind: 'ssl', ok: false, status_code: null, ms: null, bytes: null, detail: '', days: null };
    const t0 = Date.now();
    const done = r => { try { sock.destroy(); } catch (e) { /* بسته شده */ } resolve({ ...out, ...r, ms: Date.now() - t0 }); };
    const sock = tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host, rejectUnauthorized: false, timeout: 10000 }, () => {
      const cert = sock.getPeerCertificate();
      if (!cert || !cert.valid_to) return done({ detail: 'گواهی خوانده نشد' });
      const days = Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86400000);
      const trusted = sock.authorized;
      done({ days, ok: days >= cfg.sslWarnDays && trusted, detail: `${days} روز تا انقضا${trusted ? '' : ' (گواهی معتبر شناخته نشد)'}` });
    });
    sock.on('timeout', () => done({ detail: 'اتصال SSL پاسخ نداد' }));
    sock.on('error', e => done({ detail: `خطای SSL: ${String(e.code || e.message).slice(0, 60)}` }));
  });
}

function rootDomain(host) {
  const p = host.replace(/^www\./, '').split('.');
  if (p.length >= 3 && ['co', 'ac', 'org', 'gov', 'id', 'net', 'sch'].includes(p[p.length - 2]) && p[p.length - 1] === 'ir') return p.slice(-3).join('.');
  return p.slice(-2).join('.');
}
const parseWhoisExpiry = text => { const m = String(text).match(/expire-date:\s*(\d{4}-\d{2}-\d{2})/i); return m ? m[1] : ''; };
function whoisIr(domain) {
  return new Promise(resolve => {
    const s = net.connect({ host: 'whois.nic.ir', port: 43, timeout: 10000 }, () => s.write(`${domain}\r\n`));
    let data = '';
    s.on('data', c => { data += c; if (data.length > 20000) s.destroy(); });
    s.on('end', () => resolve(data)); s.on('close', () => resolve(data));
    s.on('timeout', () => { s.destroy(); resolve(''); }); s.on('error', () => resolve(''));
  });
}
async function checkDomain(cfg) {
  const domain = rootDomain(cfg.host);
  const out = { target: 'domain', kind: 'domain', ok: true, status_code: null, ms: null, bytes: null, detail: 'نامشخص', days: null };
  const t0 = Date.now();
  try {
    let date = '';
    if (domain.endsWith('.ir')) date = parseWhoisExpiry(await whoisIr(domain));
    else {
      const res = await fetch(`https://rdap.org/domain/${domain}`, { signal: AbortSignal.timeout(10000) });
      if (res.ok) date = ((await res.json()).events || []).find(e => e.eventAction === 'expiration')?.eventDate || '';
    }
    const t = date ? new Date(date).getTime() : NaN;
    if (Number.isFinite(t)) { out.days = Math.floor((t - Date.now()) / 86400000); out.ok = out.days >= cfg.domainWarnDays; out.detail = `${out.days} روز تا انقضای دامنه`; }
  } catch (e) { /* نامشخص می‌ماند؛ هشدار نمی‌سازد */ }
  out.ms = Date.now() - t0;
  return out;
}

// بررسی عمیق پنل با «کلید ناظر». فقط تعداد سفارش‌ها و مشتریان خوانده می‌شود؛ کلید هرگز در خروجی نمی‌آید.
async function checkPanel(cfg) {
  const out = { target: 'panel', kind: 'panel', ok: false, status_code: null, ms: null, bytes: null, detail: '', orders: null, customers: null };
  const t0 = Date.now();
  try {
    const res = await fetch(`${cfg.base}/api/v1/monitor/summary`, { headers: { 'x-monitor-key': cfg.key, 'User-Agent': 'EmperorSiteMonitor/1.0' }, signal: AbortSignal.timeout(15000) });
    out.status_code = res.status;
    if (res.status === 401) out.detail = 'کلید ناظر نامعتبر یا ابطال شده است';
    else if (res.status === 429) out.detail = 'محدودیت تعداد درخواست؛ بعداً دوباره بررسی می‌شود';
    else if (!res.ok) out.detail = `کد وضعیت ${res.status}`;
    else {
      const j = await res.json();
      out.orders = Number(j.orders); out.customers = Number(j.customers);
      out.ok = Number.isFinite(out.orders) && out.orders > 0;
      out.detail = out.ok ? `${out.orders} سفارش، ${out.customers} مشتری` : 'تعداد سفارش‌ها صفر یا نامعتبر است';
    }
  } catch (e) { out.detail = `خطا: ${String(e.cause?.code || e.message).replace(cfg.key, '***').slice(0, 100)}`; }
  out.ms = Date.now() - t0;
  return out;
}

// ---------- ذخیره و مقایسه (Supabase) ----------
function createStore(config) {
  const url = (config.productsUrl || '').replace(/shop-products\/?$/, 'site-checks');
  const enabled = () => url.startsWith('https://') && url.endsWith('site-checks') && Boolean(config.syncKey);
  const call = async body => {
    if (!enabled()) throw new Error('ذخیره‌ساز تنظیم نشده');
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-sync-key': config.syncKey }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`ذخیره‌ساز ${res.status}`);
    return res.json();
  };
  return {
    enabled,
    insert: rows => call({ action: 'insert', rows }),
    daily: async days => (await call({ action: 'daily', days })).days || [],
  };
}

// ---------- گزارش ----------
const fa = n => String(n).replace(/\d/g, d => '۰۱۲۳۴۵۶۷۸۹'[d]);
const pct = (a, b) => (b > 0 ? Math.round((a / b) * 100) : null);
const trend = (now, prev) => (prev && now ? (now > prev * 1.2 ? `⬆️ کندتر از دیروز (${fa(prev)}ms)` : now < prev * 0.8 ? `⬇️ سریع‌تر از دیروز (${fa(prev)}ms)` : `مثل دیروز (${fa(prev)}ms)`) : 'مقایسه‌ای نیست');

function buildReport(cfg, run, daily) {
  const pages = run.filter(r => r.kind === 'page');
  const bad = run.filter(r => !r.ok && !(r.kind === 'domain' && r.days === null));
  const slow = pages.filter(r => r.ok && r.ms > cfg.slowMs);
  const okMs = pages.filter(r => r.ok).map(r => r.ms);
  const avg = okMs.length ? Math.round(okMs.reduce((a, b) => a + b, 0) / okMs.length) : null;
  const today = daily[0], prev = daily[1];
  const lines = [
    `${bad.length ? '⚠️' : '✅'} گزارش سایت (${cfg.host})`,
    bad.length ? `${fa(bad.length)} مورد مشکل دارد.` : 'همه‌چیز سالم است.',
    '',
  ];
  for (const r of run.filter(x => x.kind === 'page')) lines.push(`${r.ok ? (r.ms > cfg.slowMs ? '🐢' : '✅') : '❌'} ${r.name || r.target}: ${r.ok ? `${fa(r.ms)}ms` : r.detail}`);
  const ssl = run.find(r => r.kind === 'ssl'), dom = run.find(r => r.kind === 'domain'), panel = run.find(r => r.kind === 'panel');
  if (ssl) lines.push(`${ssl.ok ? '🔒' : '❌'} SSL: ${ssl.days !== null && ssl.days !== undefined ? `${fa(ssl.days)} روز مانده` : ssl.detail}`);
  if (dom && dom.days !== null && dom.days !== undefined) lines.push(`${dom.ok ? '🌐' : '⚠️'} دامنه: ${fa(dom.days)} روز تا انقضا`);
  if (panel) lines.push(`${panel.ok ? '📊' : '❌'} داده‌های پنل: ${panel.detail}`);
  const avgToday = today?.avg_ms || avg;
  lines.push('', `میانگین سرعت امروز: ${avgToday ? `${fa(avgToday)}ms` : '—'} | ${trend(avgToday, prev?.avg_ms)}`);
  if (today && today.page_checks) lines.push(`دسترس‌پذیری امروز: ${fa(pct(today.page_checks - today.page_fails, today.page_checks))}٪ (${fa(today.page_checks)} بررسی)`);
  if (slow.length) lines.push(`کند (بیش از ${fa(cfg.slowMs)}ms): ${slow.map(r => r.name || r.target).join('، ')}`);
  return { text: lines.join('\n'), numbers: { problems: bad.map(r => ({ name: r.name || r.target, why: r.detail })), avgMs: avg, prevAvgMs: prev?.avg_ms || null, availabilityPct: today && today.page_checks ? pct(today.page_checks - today.page_fails, today.page_checks) : null, sslDays: ssl?.days ?? null, domainDays: dom?.days ?? null } };
}

function buildWeekly(cfg, days) {
  if (!days.length) return 'هنوز سابقه‌ای ذخیره نشده است. چند ساعت بعد دوباره بزنید.';
  const rows = days.slice(0, 7).map(d => {
    const av = pct(d.page_checks - d.page_fails, d.page_checks);
    const failed = d.failed_targets ? ` — مشکل: ${Object.keys(d.failed_targets).join('، ')}` : '';
    return `${d.day}: دسترس‌پذیری ${av === null ? '—' : `${fa(av)}٪`} | میانگین ${d.avg_ms ? `${fa(d.avg_ms)}ms` : '—'}${failed}`;
  });
  return `📈 هفتهٔ اخیر (${cfg.host})\n${rows.join('\n')}`;
}

// ---------- راه‌انداز ----------
function start(ctx) {
  const { config, bale, gemini, admin } = ctx;
  if (env.SITE_MONITOR === '0') return console.log('site monitor: off');
  const cfg = readConfig();
  if (cfg.error) return console.error(`site monitor: ${cfg.error}`);
  const store = createStore(config);
  const log = e => console.error(`site monitor: ${String(e.message || e).split(cfg.key || '\u0000').join('***')}`);
  const st = { pages: {}, ssl: { alertedAt: 0 }, domain: { alertedAt: 0 }, panel: { fails: 0, alertedAt: 0, lastOrders: null }, lastRun: null, lastReportDay: '', lastSsl: 0, lastDomain: 0, lastPanel: 0, running: false, lastManual: 0 };
  const tehran = () => { const t = new Date(Date.now() + 210 * 60000); return { hour: t.getUTCHours(), day: t.toISOString().slice(0, 10) }; };
  const notify = async text => { for (const id of config.adminIds) await bale.sendMessage(id, text).catch(log); };

  async function runChecks({ full = false } = {}) {
    if (st.running) return st.lastRun || [];
    st.running = true;
    try {
      const results = [];
      for (const p of cfg.pages) results.push({ ...(await checkPage(cfg, p)), name: p.name });
      const now = Date.now();
      if (full || now - st.lastSsl > 6 * 3600000) { results.push(await checkSsl(cfg)); st.lastSsl = now; }
      if (cfg.domainCheck && (full || now - st.lastDomain > 24 * 3600000)) { results.push(await checkDomain(cfg)); st.lastDomain = now; }
      if (cfg.key && (full || now - st.lastPanel > 3600000)) { results.push(await checkPanel(cfg)); st.lastPanel = now; }
      st.lastRun = [...results, ...(st.lastRun || []).filter(o => !results.some(r => r.kind === o.kind && (o.kind === 'page' ? r.target === o.target : true)))];
      await alerts(results);
      if (store.enabled()) {
        const runId = String(now);
        store.insert(results.map(r => ({ run_id: runId, target: r.target, kind: r.kind, ok: r.ok, status_code: r.status_code, ms: r.ms, bytes: r.bytes, detail: r.detail }))).catch(log);
      }
      return st.lastRun;
    } finally { st.running = false; }
  }

  // هشدار فوری بدون تکرار: یک بار هنگام خرابی، یک بار هنگام بهبود، یادآوری حداکثر هر ۱۲ ساعت
  async function alerts(results) {
    for (const r of results.filter(x => x.kind === 'page')) {
      const s = (st.pages[r.target] = st.pages[r.target] || { fails: 0, slow: 0, down: false, slowAlerted: false, downAt: 0 });
      if (!r.ok) {
        s.fails += 1; s.slow = 0;
        if (s.fails >= 2 && (!s.down || Date.now() - s.downAt > 12 * 3600000)) { s.down = true; s.downAt = Date.now(); await notify(`⚠️ صفحهٔ «${r.name}» مشکل دارد:\n${r.detail}`); }
      } else {
        if (s.down) { s.down = false; await notify(`✅ صفحهٔ «${r.name}» دوباره سالم شد.`); }
        s.fails = 0;
        if (r.ms > cfg.slowMs) { s.slow += 1; if (s.slow >= 3 && !s.slowAlerted) { s.slowAlerted = true; await notify(`🐢 صفحهٔ «${r.name}» کند است (${fa(r.ms)}ms، آستانه ${fa(cfg.slowMs)}ms).`); } }
        else { s.slow = 0; s.slowAlerted = false; }
      }
    }
    const ssl = results.find(x => x.kind === 'ssl');
    if (ssl && !ssl.ok && Date.now() - st.ssl.alertedAt > 3 * 86400000) { st.ssl.alertedAt = Date.now(); await notify(`🔒 مشکل SSL سایت: ${ssl.detail}`); }
    const dom = results.find(x => x.kind === 'domain');
    if (dom && !dom.ok && dom.days !== null && Date.now() - st.domain.alertedAt > 7 * 86400000) { st.domain.alertedAt = Date.now(); await notify(`🌐 دامنه ${fa(dom.days)} روز دیگر منقضی می‌شود. تمدید کنید.`); }
    const panel = results.find(x => x.kind === 'panel');
    if (panel) {
      const prev = st.panel.lastOrders;
      const dropped = panel.ok && prev > 20 && panel.orders < prev * 0.5;
      st.panel.fails = panel.ok && !dropped ? 0 : st.panel.fails + 1;
      if (panel.ok) st.panel.lastOrders = Math.max(panel.orders, dropped ? prev : 0) || panel.orders;
      if (st.panel.fails >= 2 && Date.now() - st.panel.alertedAt > 12 * 3600000) {
        st.panel.alertedAt = Date.now();
        await notify(dropped ? `📊 تعداد سفارش‌های پنل ناگهان کم شد (${fa(prev)} → ${fa(panel.orders)}). بررسی کنید.` : `📊 بررسی داده‌های پنل ${fa(st.panel.fails)} بار پشت‌سرهم ناموفق بود: ${panel.detail}`);
      }
    }
  }

  async function dailyReport() {
    const run = await runChecks({ full: true });
    let daily = [];
    try { daily = store.enabled() ? await store.daily(3) : []; } catch (e) { log(e); }
    const { text, numbers } = buildReport(cfg, run, daily);
    let ai = '';
    if (config.geminiKey && gemini) {
      try { ai = await gemini.quick('تو دستیار فنی یک فروشگاه هستی. از روی این اعداد فقط ۲ تا ۳ جملهٔ ساده و دقیق فارسی بنویس: وضعیت کلی و مهم‌ترین کار پیشنهادی. چیزی از خودت نساز.', JSON.stringify(numbers)); } catch (e) { /* گزارش بدون خلاصه فرستاده می‌شود */ }
    }
    await notify(ai ? `${text}\n\n🤖 ${ai.slice(0, 500)}` : text);
  }

  async function tick() {
    const { hour, day } = tehran();
    if (hour >= cfg.reportHour && st.lastReportDay !== day) { st.lastReportDay = day; await dailyReport(); return; }
    await runChecks();
  }

  // دستورهای مدیر (/site و /sitelog) بدون دست زدن به کد اصلی ربات
  const origHandle = admin.handleAdmin;
  admin.handleAdmin = async m => {
    const text = (m.text || '').trim();
    const id = m.from?.id;
    if ((text === '/site' || text === '/sitelog') && m.chat?.type === 'private' && config.adminIds.has(id)) {
      try {
        if (text === '/site') {
          if (Date.now() - st.lastManual < 30000) { await bale.sendMessage(id, 'کمی صبر کنید و دوباره بزنید.'); return true; }
          st.lastManual = Date.now();
          await bale.sendMessage(id, 'در حال بررسی سایت…');
          const run = await runChecks({ full: true });
          let daily = []; try { daily = store.enabled() ? await store.daily(3) : []; } catch (e) { log(e); }
          await bale.sendMessage(id, buildReport(cfg, run, daily).text);
        } else {
          await bale.sendMessage(id, store.enabled() ? buildWeekly(cfg, await store.daily(7)) : 'ذخیره‌ساز تنظیم نشده است.');
        }
      } catch (e) { log(e); await bale.sendMessage(id, 'بررسی انجام نشد. بعداً دوباره امتحان کنید.').catch(() => {}); }
      return true;
    }
    return origHandle(m);
  };

  const timer = setInterval(() => tick().catch(log), cfg.everyMin * 60000);
  if (timer.unref) timer.unref();
  { const t = tehran(); if (t.hour >= cfg.reportHour) st.lastReportDay = t.day; } // بعد از ری‌استارت گزارش تکراری نفرستد
  setTimeout(() => tick().catch(log), 60000).unref?.();
  setImmediate(() => {});
  console.log(`site monitor: ${cfg.host} | ${cfg.pages.length} pages | every ${cfg.everyMin}m | report ${cfg.reportHour}:00 Tehran${cfg.key ? ' | panel key on' : ''}`);
  return { runChecks, st };
}

module.exports = { start, _test: { readConfig, parseWhoisExpiry, rootDomain, buildReport, buildWeekly, checkPage, checkSsl, checkPanel } };
