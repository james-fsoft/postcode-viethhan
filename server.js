require('dotenv').config();
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs   = require('fs');
const https = require('https');
const http  = require('http');
const zlib  = require('zlib');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);

// Parse USERS env: "admin:pass123,user2:secret"
// Gộp thêm MỌI biến bắt đầu bằng USERS_EXTRA (USERS_EXTRA, USERS_EXTRA2, …) —
// để THÊM account mới bằng cách tạo BIẾN MỚI, không phải mở/sửa biến cũ.
const USERS = {};
const usersEnv = process.env.USERS || (process.env.ADMIN_PASS ? `${process.env.ADMIN_USER || 'admin'}:${process.env.ADMIN_PASS}` : '');
const extraUserSrc = Object.keys(process.env).filter(k => /^USERS_EXTRA/i.test(k)).sort().map(k => process.env[k] || '');
[usersEnv, ...extraUserSrc].join(',').split(',').forEach(pair => {
  const idx = pair.indexOf(':');
  if (idx > 0) USERS[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
});

// Nhóm account được phép vào VC24 Global (kế toán & công nợ). Thêm/bớt qua env
// VC24_USERS="vhpro,vc24a,vc24b,vc24c". 3 account ngang quyền — mọi thao tác đều ghi log kèm tên.
const VC24_USERS = new Set(
  (process.env.VC24_USERS ?? 'vhpro,vc24a,vc24b,vc24c').split(',').map(s => s.trim()).filter(Boolean)
);
const DISABLED_USERS = new Set((process.env.DISABLED_USERS ?? 'user1').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
function isDisabled(user) { return typeof user === 'string' && DISABLED_USERS.has(user.toLowerCase()); }
function isVC24(user) { return !!user && !isDisabled(user) && VC24_USERS.has(user); }
// Operations accounts have the hub and shipping, but no finance access.
const SHIPPING_USERS = new Set((process.env.SHIPPING_USERS ?? '').split(',').map(s => s.trim()).filter(Boolean));
function isOps(user) { return isVC24(user) || (!!user && !isDisabled(user) && SHIPPING_USERS.has(user)); }
// Historical shipping-only access; match the role allowlist without changing registered username authentication.
const SHIPPING_VIEW_USERS = new Set((process.env.SHIPPING_VIEW_USERS ?? 'VC11,VC12,VC24').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
function isShippingViewer(user) {
  return typeof user === 'string' && !isDisabled(user) && SHIPPING_VIEW_USERS.has(user.toLowerCase()) && Object.prototype.hasOwnProperty.call(USERS, user);
}
function canShipping(user) { return isOps(user) || isShippingViewer(user); }

const JWT_SECRET = process.env.SESSION_SECRET || (process.env.NODE_ENV !== 'production' ? crypto.randomBytes(32).toString('hex') : null);
if (!JWT_SECRET) throw new Error('SESSION_SECRET must be configured in production');
const COOKIE = 'vh_token';
// Để trống = chỉ dùng trên domain hiện tại. Đặt '.transflash.app' để dùng CHUNG đăng nhập
// giữa các subdomain (vd app.transflash.app + ketoan.transflash.app) — đăng nhập 1 lần.
const COOKIE_DOMAIN = process.env.COOKIE_DOMAIN || undefined;
function authCookieOpts(extra = {}) {
  return { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/', domain: COOKIE_DOMAIN, ...extra };
}

app.use(express.json({ limit: '12mb' }));   // 12mb: đủ cho dữ liệu kế toán VC24 upload
app.use(express.urlencoded({ extended: true, limit: '12mb' }));
app.use(cookieParser());

// ── Helper: gọi HTTP/HTTPS, tự follow redirect, trả về JSON ─────────────────
function getJson(url, extraHeaders = {}, depth = 0) {
  return new Promise((resolve, reject) => {
    if (depth > 4) return reject(new Error('Too many redirects'));

    const parsed  = new URL(url);
    const lib     = parsed.protocol === 'https:' ? https : http;
    const options = {
      hostname: parsed.hostname,
      port:     parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path:     parsed.pathname + parsed.search,
      method:   'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible)',
        'Accept':     'application/json',
        ...extraHeaders,
      },
    };

    const req = lib.request(options, (res) => {
      // Follow redirect
      if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
        res.resume();
        const loc     = res.headers.location || '';
        const nextUrl = loc.startsWith('http') ? loc : `${parsed.protocol}//${parsed.hostname}${loc}`;
        return getJson(nextUrl, extraHeaders, depth + 1).then(resolve).catch(reject);
      }

      let raw = '';
      res.on('data', d => { raw += d; });
      res.on('end', () => {
        try {
          resolve(JSON.parse(raw));
        } catch {
          reject(new Error(`[HTTP ${res.statusCode}] ${raw.slice(0, 500)}`));
        }
      });
    });

    req.on('error', reject);
    req.end();
  });
}

// ── Helper: gọi HTTP/HTTPS, tự follow redirect, trả về text thô (cho XML) ─────
function getText(url, extraHeaders = {}, depth = 0) {
  return new Promise((resolve, reject) => {
    if (depth > 4) return reject(new Error('Too many redirects'));

    const parsed  = new URL(url);
    const lib     = parsed.protocol === 'https:' ? https : http;
    const options = {
      hostname: parsed.hostname,
      port:     parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path:     parsed.pathname + parsed.search,
      method:   'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible)',
        'Accept':     'application/xml, text/xml, */*',
        ...extraHeaders,
      },
    };

    const req = lib.request(options, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
        res.resume();
        const loc     = res.headers.location || '';
        const nextUrl = loc.startsWith('http') ? loc : `${parsed.protocol}//${parsed.hostname}${loc}`;
        return getText(nextUrl, extraHeaders, depth + 1).then(resolve).catch(reject);
      }
      let raw = '';
      res.on('data', d => { raw += d; });
      res.on('end', () => resolve(raw));
    });

    // Timeout 9s — tránh treo function nếu cổng :38010 bị chặn (Vercel egress)
    req.setTimeout(9000, () => req.destroy(new Error('UPSTREAM_TIMEOUT: không kết nối được tới máy chủ Hải quan (có thể bị chặn cổng/IP)')));
    req.on('error', reject);
    req.end();
  });
}

// Gửi file HTML kèm header chống cache (tránh trình duyệt giữ bản cũ sau khi deploy)
function sendPage(res, ...parts) {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.sendFile(path.join(__dirname, ...parts));
}

// Domain gốc — đổi domain chỉ cần sửa biến môi trường SITE_URL (1 chỗ duy nhất)
const BASE_URL = process.env.SITE_URL || 'https://logistics.transflash.app';

// Trả trang HTML và chèn __BASE__ = domain hiện tại (+ các thay thế khác nếu có)
const _tplCache = {};
function sendTpl(res, file, extra = {}) {
  let html = _tplCache[file];
  if (!html || process.env.NODE_ENV !== 'production') {
    html = fs.readFileSync(path.join(__dirname, 'views', file), 'utf8');
    if (process.env.NODE_ENV === 'production') _tplCache[file] = html;
  }
  html = html.split('__BASE__').join(BASE_URL)
             .split('__BASE_HOST__').join(BASE_URL.replace(/^https?:\/\//, ''));
  for (const [k, v] of Object.entries(extra)) html = html.split(k).join(v);
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate').type('html').send(html);
}

// ── Auth middleware ───────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (userFromReq(req)) return next();
  if (req.headers.accept?.includes('application/json')) {
    return res.status(401).json({ ok: false, message: 'Unauthorized' });
  }
  res.clearCookie(COOKIE, authCookieOpts());
  res.redirect('/login');
}

// ── Public assets ─────────────────────────────────────────────────────────────
app.get('/logo.png', (req, res) => res.sendFile(path.join(__dirname, 'logo.png')));
app.get('/logo.svg', (req, res) => {
  res.set('Cache-Control', 'public, max-age=86400').type('image/svg+xml')
     .send(fs.readFileSync(path.join(__dirname, 'views', 'logo.svg'), 'utf8'));
});
app.get('/og.svg', (req, res) => {
  let svg = fs.readFileSync(path.join(__dirname, 'views', 'og.svg'), 'utf8')
    .split('__BASE_HOST__').join(BASE_URL.replace(/^https?:\/\//, ''));
  res.set('Cache-Control', 'public, max-age=86400').type('image/svg+xml').send(svg);
});

// ── Public routes ─────────────────────────────────────────────────────────────
app.get('/login', (req, res) => {
  if (userFromReq(req)) return res.redirect('/');
  sendPage(res, 'login.html');
});

app.post('/api/login', async (req, res) => {
  const { password, remember } = req.body;
  const username = String(req.body.username || '').trim();   // bỏ khoảng trắng thừa ở tên đăng nhập
  if (username && await verifyPassword(username, password)) {
    // Nhóm VC24 (kế toán dùng chung): KHÔNG giữ đăng nhập dài — luôn dùng cookie
    // phiên (đóng trình duyệt là phải nhập lại), bỏ qua "remember 30 ngày".
    if (isVC24(username)) {
      const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '12h' });
      res.cookie(COOKIE, token, authCookieOpts());   // không maxAge → cookie phiên
      return res.json({ ok: true });
    }
    const expiresIn = remember === 'true' ? '30d' : '12h';
    const maxAge    = remember === 'true' ? 30 * 86400 * 1000 : 12 * 3600 * 1000;
    const token = jwt.sign({ username }, JWT_SECRET, { expiresIn });
    res.cookie(COOKIE, token, authCookieOpts({ maxAge }));
    // Viewer chỉ-xem-shipping: vào thẳng /shipping (các trang khác đằng nào cũng bị chặn).
    return res.json({ ok: true, redirect: isShippingViewer(username) ? '/shipping' : '/' });
  }
  return res.status(401).json({ ok: false, message: 'Invalid credentials' });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie(COOKIE, authCookieOpts());
  res.json({ ok: true });
});

// Cho biết bản code đang chạy live là commit nào (để kiểm tra deploy đã cập nhật chưa)
app.get('/api/version', (req, res) => {
  res.set('Cache-Control', 'no-store').json({
    commit: (process.env.VERCEL_GIT_COMMIT_SHA || 'local').slice(0, 7),
    msg: process.env.VERCEL_GIT_COMMIT_MESSAGE || '',
  });
});

// Đổi mật khẩu của CHÍNH MÌNH (cần mật khẩu hiện tại)
app.post('/api/change-password', requireAuth, async (req, res) => {
  const user = userFromReq(req);
  const { oldPassword, newPassword } = req.body || {};
  if (!user) return res.json({ ok: false, reason: 'auth' });
  if (!useRedis) return res.json({ ok: false, reason: 'noredis' });
  if (!(await verifyPassword(user, oldPassword))) return res.json({ ok: false, reason: 'oldwrong' });
  const np = String(newPassword || '').trim();   // mật khẩu mới (bỏ khoảng trắng thừa)
  if (np.length < 6) return res.json({ ok: false, reason: 'short' });
  if (!(await setPassword(user, np))) return res.json({ ok: false, reason: 'save' });
  await vcLog('password', 'Đổi mật khẩu của chính mình', user);
  res.json({ ok: true });
});

// Khôi phục mật khẩu của CHÍNH MÌNH về mật khẩu gốc (env) — xóa override Redis.
// Dùng khi quên mật khẩu đã đổi mà phiên còn đăng nhập. Phiên hợp lệ = đã xác thực.
app.post('/api/restore-password', requireAuth, async (req, res) => {
  const user = userFromReq(req);
  if (!user) return res.json({ ok: false, reason: 'auth' });
  if (!useRedis) return res.json({ ok: false, reason: 'noredis' });
  if (!USERS[user]) return res.json({ ok: false, reason: 'noenv' });   // không có mật khẩu env -> không cho (tránh tự khóa)
  if (!(await clearPassword(user))) return res.json({ ok: false, reason: 'save' });
  await vcLog('password', 'Khôi phục mật khẩu gốc (env) của chính mình', user);
  res.json({ ok: true });
});

// Tải file qua server: nhận base64 client dựng, trả về dạng attachment thật.
// Dùng cho trình duyệt trong app (Zalo/Messenger/Kakao) — webview không tải được
// blob do JS tạo, nhưng tải tốt response HTTP có Content-Disposition: attachment.
app.post('/api/download', requireAuth, (req, res) => {
  const { filename, b64, type } = req.body || {};
  if (!b64) return res.status(400).send('no data');
  let buf;
  try { buf = Buffer.from(String(b64), 'base64'); } catch { return res.status(400).send('bad data'); }
  if (!buf.length || buf.length > 15 * 1024 * 1024) return res.status(413).send('size');
  const safe = (String(filename || 'download.xlsx').replace(/[^\w.\-]+/g, '_').slice(0, 120)) || 'download.xlsx';
  const ct = type === 'pdf' ? 'application/pdf'
    : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  res.setHeader('Content-Type', ct);
  res.setHeader('Content-Disposition', `attachment; filename="${safe}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(buf);
});

// ── Juso proxy (행정안전부 도로명주소 API) ────────────────────────────────────
app.get('/api/juso', requireAuth, async (req, res) => {
  const { q } = req.query;
  if (!q) return res.status(400).json({ error: 'Missing query' });

  const confmKey = req.headers['x-juso-key'] || process.env.JUSO_API_KEY;
  if (!confmKey) return res.status(400).json({ error: 'NO_KEY' });

  try {
    const data = await getJson(
      `https://www.juso.go.kr/addrlink/addrLinkApi.do`
      + `?currentPage=1&countPerPage=10`
      + `&keyword=${encodeURIComponent(q)}`
      + `&confmKey=${encodeURIComponent(confmKey)}`
      + `&resultType=json`
    );
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ── UNI-PASS proxy (관세청 화물통관진행정보 조회) ──────────────────────────────
// Tra trạng thái thông quan hàng nhập theo 화물관리번호 (cargMtNo) hoặc B/L (mblNo/hblNo + blYy)
// PUBLIC: khách (chưa login) cũng tra được đơn lẻ. Upload Excel hàng loạt do client chặn (cần login).
app.get('/api/cargo', async (req, res) => {
  let { cargMtNo, mblNo, hblNo, blYy } = req.query;
  if (!cargMtNo && !mblNo && !hblNo)
    return res.status(400).json({ error: 'Missing query' });

  const key = req.headers['x-unipass-key'] || process.env.UNIPASS_API_KEY;
  if (!key) return res.status(400).json({ error: 'NO_KEY' });

  let qs = `crkyCn=${encodeURIComponent(key)}`;
  if (cargMtNo) {
    qs += `&cargMtNo=${encodeURIComponent(String(cargMtNo).replace(/-/g, '').trim())}`;
  } else if (mblNo) {
    qs += `&mblNo=${encodeURIComponent(String(mblNo).trim())}&blYy=${encodeURIComponent(blYy || '')}`;
  } else if (hblNo) {
    qs += `&hblNo=${encodeURIComponent(String(hblNo).trim())}&blYy=${encodeURIComponent(blYy || '')}`;
  }

  try {
    const xml = await getText(
      `https://unipass.customs.go.kr:38010/ext/rest/cargCsclPrgsInfoQry/retrieveCargCsclPrgsInfo?${qs}`
    );
    res.type('application/xml').send(xml);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ── Tiện ích: tỷ giá KRW↔VND (proxy + cache 1h) ──────────────────────────────
let fxCache = null;
app.get('/api/fx', async (req, res) => {
  try {
    if (fxCache && Date.now() - fxCache.fetchedAt < 3600 * 1000) return res.json(fxCache);
    const data = await getJson('https://open.er-api.com/v6/latest/KRW');
    if (!data.rates || !data.rates.VND) throw new Error('NO_RATE');
    fxCache = { vnd: data.rates.VND, updated: data.time_last_update_utc || '', fetchedAt: Date.now() };
    res.json(fxCache);
  } catch (e) {
    if (fxCache) return res.json(fxCache);   // dùng bản cũ nếu lỗi
    res.status(500).json({ error: e.message });
  }
});

// ── Tiện ích: tỷ giá Vietcombank KRW (proxy + cache 1h) ──────────────────────
let vcbCache = null;
app.get('/api/vcb', async (req, res) => {
  try {
    if (vcbCache && Date.now() - vcbCache.fetchedAt < 3600 * 1000) return res.json(vcbCache);
    const data = await getJson('https://www.vietcombank.com.vn/api/exchangerates?date=now');
    const krw = (data.Data || []).find(x => x.currencyCode === 'KRW');
    if (!krw) throw new Error('NO_KRW');
    vcbCache = { cash: krw.cash, transfer: krw.transfer, sell: krw.sell, updated: data.UpdatedDate || '', fetchedAt: Date.now() };
    res.json(vcbCache);
  } catch (e) {
    if (vcbCache) return res.json(vcbCache);
    res.status(500).json({ error: e.message });
  }
});

// ── Tiện ích: lịch nghỉ lễ Hàn Quốc (proxy + cache 24h) ──────────────────────
const holCache = {};
app.get('/api/holidays', async (req, res) => {
  const year = /^\d{4}$/.test(req.query.year) ? req.query.year : String(new Date().getFullYear());
  try {
    if (holCache[year] && Date.now() - holCache[year].fetchedAt < 86400 * 1000) return res.json(holCache[year].list);
    const data = await getJson(`https://date.nager.at/api/v3/PublicHolidays/${year}/KR`);
    const list = (Array.isArray(data) ? data : []).map(h => ({ date: h.date, ko: h.localName, en: h.name }));
    holCache[year] = { list, fetchedAt: Date.now() };
    res.json(list);
  } catch (e) {
    if (holCache[year]) return res.json(holCache[year].list);
    res.status(500).json({ error: e.message });
  }
});

// ── Gói dịch vụ ───────────────────────────────────────────────────────────────
const PLANS = {
  trial:      { maxLookups: 15, maxPerLookup: 30 },
  pro:        { maxLookups: 0,  maxPerLookup: 2000 },   // 0 = không giới hạn lượt
  enterprise: { maxLookups: 0,  maxPerLookup: 10000 },
  // Gói tính theo ITEM (số địa chỉ): trừ dần theo số địa chỉ tra, có tổng ngân sách.
  pro10k:     { maxItems: 10000, maxPerLookup: 2000 },  // Pro tạm: tổng 10.000 địa chỉ
};

// Gán gói mặc định ngay trong code (tạm thời) — env USER_PLANS vẫn ghi đè được.
const DEFAULT_PLANS = { VC11: 'pro10k' };

// USER_PLANS env: "admin:trial,company1:pro" — mặc định trial.
// Gộp mọi biến bắt đầu bằng USER_PLANS (USER_PLANS, USER_PLANS2, …) để thêm gói
// cho account mới bằng biến MỚI, không phải sửa biến cũ.
function getPlan(username) {
  const map = {};
  Object.keys(process.env).filter(k => /^USER_PLANS/i.test(k)).sort().forEach(k => {
    (process.env[k] || '').split(',').forEach(p => {
      const i = p.indexOf(':');
      if (i > 0) map[p.slice(0, i).trim()] = p.slice(i + 1).trim();
    });
  });
  const name = map[username] || DEFAULT_PLANS[username] || 'trial';
  return { name, maxLookups: 0, maxPerLookup: 0, maxItems: 0, ...(PLANS[name] || PLANS.trial) };
}

// ── Bộ đếm lượt phía server (chống bypass) ───────────────────────────────────
// Dùng Redis REST (Vercel Storage / Upstash). Nhận nhiều tên biến môi trường.
const UPSTASH_URL   = process.env.UPSTASH_REDIS_REST_URL   || process.env.KV_REST_API_URL;
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const useRedis = !!(UPSTASH_URL && UPSTASH_TOKEN);
const memUsage = new Map();

async function redisCmd(...parts) {
  const url = `${UPSTASH_URL}/${parts.map(encodeURIComponent).join('/')}`;
  const data = await getJson(url, { Authorization: `Bearer ${UPSTASH_TOKEN}` });
  return data.result;
}
// Lưu/đọc chuỗi lớn (JSON) — dùng POST body để không vướng giới hạn độ dài URL
// Ghi Redis, TỰ THỬ LẠI khi lỗi tạm thời (mạng / 429 / 5xx) — tránh "lưu thất bại" chớp nhoáng.
async function redisSetX(key, value) {
  if (!useRedis) return { ok: false, status: 0, body: 'no-redis' };
  let last = { ok: false, status: -1, body: '' };
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(`${UPSTASH_URL}/set/${encodeURIComponent(key)}`, {
        method: 'POST', headers: { Authorization: `Bearer ${UPSTASH_TOKEN}` }, body: String(value),
      });
      let body = ''; try { body = (await r.text()).slice(0, 160); } catch { /* ok */ }
      last = { ok: r.ok, status: r.status, body };
      if (r.ok) return last;
      if (r.status && r.status < 500 && r.status !== 429) return last;   // lỗi vĩnh viễn (4xx trừ 429) -> khỏi thử lại
    } catch (e) { last = { ok: false, status: -1, body: String((e && e.message) || e).slice(0, 160) }; }
    await new Promise(res => setTimeout(res, 300 * (i + 1)));   // chờ tăng dần rồi thử lại
  }
  return last;
}
async function redisSet(key, value) { return (await redisSetX(key, value)).ok; }
async function redisGet(key) {
  if (!useRedis) return null;
  try {
    const r = await fetch(`${UPSTASH_URL}/get/${encodeURIComponent(key)}`, {
      headers: { Authorization: `Bearer ${UPSTASH_TOKEN}` },
    });
    if (!r.ok) return null;
    const j = await r.json();
    return j.result;
  } catch { return null; }
}
// ── Mật khẩu: override (băm scrypt) lưu Redis, ưu tiên hơn env USERS ─────────
const PW_KEY = 'auth:pw';
async function loadPwOverrides() {
  if (!useRedis) return {};
  try { const s = await redisGet(PW_KEY); return s ? JSON.parse(s) : {}; } catch { return {}; }
}
function hashPw(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(String(pw), salt, 32).toString('hex') };
}
function pwMatches(rec, pw) {
  if (!rec || !rec.salt || !rec.hash) return false;
  try {
    const h = crypto.scryptSync(String(pw), rec.salt, 32).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(rec.hash, 'hex'), Buffer.from(h, 'hex'));
  } catch { return false; }
}
// Xác thực: nếu có override trong Redis -> so băm; nếu không -> so env USERS.
// BỎ khoảng trắng thừa đầu/cuối của mật khẩu (khi gõ/tự điền lỡ có dấu cách) -> vẫn nhận.
async function verifyPassword(user, pw) {
  if (!user || pw == null) return false;
  if (isDisabled(user)) return false;   // account đã xoá/khoá -> luôn từ chối
  const p = String(pw).trim();
  const ov = await loadPwOverrides();
  if (ov[user]) return pwMatches(ov[user], p);
  return !!(USERS[user] && String(USERS[user]).trim() === p);
}
async function setPassword(user, pw) {
  if (!useRedis) return false;
  const ov = await loadPwOverrides();
  ov[user] = hashPw(String(pw).trim());   // lưu mật khẩu ĐÃ bỏ khoảng trắng thừa
  return redisSet(PW_KEY, JSON.stringify(ov));
}
async function clearPassword(user) {   // xóa override -> mật khẩu quay về env gốc
  if (!useRedis) return false;
  const ov = await loadPwOverrides();
  if (!ov[user]) return true;
  delete ov[user];
  return redisSet(PW_KEY, JSON.stringify(ov));
}
// KHÔI PHỤC mật khẩu khi quên: đặt env USERS_RESET="vhpro:matkhaumoi,..." rồi redeploy.
// Lúc khởi động sẽ GHI ĐÈ mật khẩu này vào Redis (thắng cả override cũ). Sau khi đăng
// nhập được, NÊN gỡ biến USERS_RESET (nếu để lại, mọi lần đổi mật khẩu trong app sẽ bị
// ghi đè về mật khẩu này ở lần cold-start sau).
async function applyPasswordResets() {
  if (!useRedis) return;
  const resets = {};
  (process.env.USERS_RESET || '').split(',').forEach(p => {
    const i = p.indexOf(':'); if (i > 0) resets[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  const names = Object.keys(resets).filter(u => USERS[u]);   // chỉ account có thật
  if (!names.length) return;
  try {
    const ov = await loadPwOverrides();
    for (const u of names) ov[u] = hashPw(resets[u]);
    await redisSet(PW_KEY, JSON.stringify(ov));
    console.log('Applied USERS_RESET for:', names.join(', '));
  } catch (e) { console.log('USERS_RESET error:', e.message); }
}
applyPasswordResets();
async function getUsage(user) {
  if (useRedis) return parseInt(await redisCmd('get', `usage:${user}`) || '0', 10);
  return memUsage.get(user) || 0;
}
async function incUsage(user) {
  if (useRedis) return parseInt(await redisCmd('incr', `usage:${user}`), 10);
  const n = (memUsage.get(user) || 0) + 1;
  memUsage.set(user, n);
  return n;
}
// Bộ đếm theo ITEM (số địa chỉ) cho gói tính theo item — key riêng, bắt đầu từ 0.
const memItems = new Map();
async function getItemUsage(user) {
  if (useRedis) return parseInt(await redisCmd('get', `items:${user}`) || '0', 10);
  return memItems.get(user) || 0;
}
async function incItemsBy(user, n) {
  const add = Math.max(0, parseInt(n, 10) || 0);
  if (useRedis) return parseInt(await redisCmd('incrby', `items:${user}`, String(add)), 10);
  const v = (memItems.get(user) || 0) + add;
  memItems.set(user, v);
  return v;
}

function userFromReq(req) {
  try { const user = jwt.verify(req.cookies?.[COOKIE], JWT_SECRET).username; return user && !isDisabled(user) ? user : null; } catch { return null; }
}

// Trang "trung tâm" riêng theo account. Thêm user mới -> thêm 1 dòng tương ứng.
const USER_HUBS = {
  vhpro: { url: '/vc24global-main', label: '🏢 VC24 Global' },
};

// ── Config endpoint — PUBLIC: khách (chưa login) cũng dùng được ──────────────
app.get('/api/config', async (req, res) => {
  const username = userFromReq(req);
  const contact = process.env.CONTACT_INFO || 'support@transflash.app';
  const jusoKey = process.env.JUSO_API_KEY || null;
  const unipassKey = !!process.env.UNIPASS_API_KEY;   // chỉ báo có/không, không lộ key

  // Khách: vào thẳng — tra tay từng địa chỉ, upload Excel tối đa 5 địa chỉ
  if (!username) {
    return res.json({
      jusoKey, unipassKey, username: null, plan: 'guest',
      maxLookups: 0, maxPerLookup: 5, maxUpload: 5,
      canUpload: true, isGuest: true, used: 0,
      redis: useRedis, contact,
    });
  }

  const plan = getPlan(username);
  let used = 0;
  try { used = plan.maxItems > 0 ? await getItemUsage(username) : await getUsage(username); } catch { /* ok */ }
  res.json({
    jusoKey, unipassKey, username,
    plan: plan.name,
    maxLookups: plan.maxLookups,
    maxPerLookup: plan.maxPerLookup,
    maxItems: plan.maxItems || 0,
    maxUpload: plan.maxPerLookup,
    canUpload: true, isGuest: false, used,
    redis: useRedis,
    contact,
    hub: USER_HUBS[username] || (isOps(username) ? { url: '/vc24global-main', label: '🏢 VC24 Global' } : canShipping(username) ? { url: '/shipping', label: '🚚 Shipping' } : null),
    vc24: isVC24(username),
    ops: isOps(username),
    shipping: canShipping(username),
  });
});

// Script dùng chung: chèn nút nổi dẫn tới "trung tâm" của user (nếu có)
app.get('/userhub.js', (req, res) => {
  res.type('application/javascript').set('Cache-Control', 'public, max-age=300').send(
    `(function(){try{fetch('/api/config').then(function(r){return r.json()}).then(function(c){`
    + `if(!c||!c.hub||!c.hub.url)return;`
    + `if(location.pathname===c.hub.url)return;`
    + `var st=document.createElement('style');`
    + `st.textContent='#userHubBtn{position:fixed;right:18px;bottom:18px;z-index:60;display:inline-flex;align-items:center;gap:7px;font-family:Segoe UI,Arial,sans-serif;font-size:.85rem;font-weight:700;color:#fff;background:linear-gradient(135deg,#4f46e5,#7c3aed);border:none;border-radius:99px;padding:11px 18px;box-shadow:0 8px 24px -6px rgba(79,70,229,.5);text-decoration:none;transition:transform .14s,box-shadow .16s}#userHubBtn:hover{transform:translateY(-2px);box-shadow:0 12px 30px -6px rgba(79,70,229,.6)}@media print{#userHubBtn{display:none}}';`
    + `document.head.appendChild(st);`
    + `var a=document.createElement('a');a.id='userHubBtn';a.href=c.hub.url;a.textContent=c.hub.label||'Trang của tôi';`
    + `(document.body||document.documentElement).appendChild(a);`
    + `}).catch(function(){})}catch(e){}})();`
  );
});

// ── Đăng ký 1 lượt tra cứu (kiểm tra + tăng đếm phía server) ─────────────────
app.post('/api/use', requireAuth, async (req, res) => {
  const username = userFromReq(req);
  if (!username) return res.status(401).json({ ok: false });
  const plan = getPlan(username);
  const count = parseInt(req.body.count || 0, 10);

  if (plan.maxPerLookup > 0 && count > plan.maxPerLookup)
    return res.json({ ok: false, reason: 'tooMany', max: plan.maxPerLookup });

  // Gói tính theo ITEM: trừ ngân sách theo số địa chỉ của lần tra này.
  if (plan.maxItems > 0) {
    try {
      const usedItems = await getItemUsage(username);
      if (usedItems + count > plan.maxItems)
        return res.json({ ok: false, reason: 'limitItems', unit: 'items', used: usedItems, max: plan.maxItems, left: Math.max(0, plan.maxItems - usedItems) });
      const newUsed = await incItemsBy(username, count);
      return res.json({ ok: true, unit: 'items', used: newUsed, left: Math.max(0, plan.maxItems - newUsed), max: plan.maxItems });
    } catch (e) {
      return res.status(500).json({ ok: false, error: e.message });
    }
  }

  if (plan.maxLookups === 0)
    return res.json({ ok: true, unlimited: true });

  try {
    const used = await getUsage(username);
    if (used >= plan.maxLookups)
      return res.json({ ok: false, reason: 'limit', used, max: plan.maxLookups });
    const newUsed = await incUsage(username);
    return res.json({ ok: true, used: newUsed, left: Math.max(0, plan.maxLookups - newUsed), max: plan.maxLookups });
  } catch (e) {
    return res.status(500).json({ ok: false, error: e.message });
  }
});

// ── Trang giới thiệu / landing mã bưu điện (đa ngôn ngữ vi/en/ko) ────────────
app.get('/about', (req, res) => {
  const file = req.query.lang === 'ko' ? 'landing-ko.html'
             : req.query.lang === 'en' ? 'landing-en.html'
             : 'landing.html';
  sendTpl(res, file);
});

// ── Landing SEO cho công cụ tra cứu thông quan (đa ngôn ngữ vi/en/ko) ─────────
app.get('/tracking-info', (req, res) => {
  const file = req.query.lang === 'ko' ? 'tracking-landing-ko.html'
             : req.query.lang === 'en' ? 'tracking-landing-en.html'
             : 'tracking-landing.html';
  sendTpl(res, file);
});

// ── Bài hướng dẫn / glossary thuật ngữ thông quan (SEO + AEO) ─────────────────
app.get('/customs-guide', (req, res) => {
  sendTpl(res, 'customs-guide.html');
});

// ── Tiện ích logistics (tỷ giá, tính cước, lịch lễ, mã sân bay) ───────────────
app.get('/tools', (req, res) => {
  sendTpl(res, 'tools.html');
});

// ── Bài SEO: PCCC, quy định thực phẩm, quy trình XNK ─────────────────────────
app.get('/pccc',         (req, res) => sendTpl(res, 'pccc-guide.html'));
app.get('/food-korea',   (req, res) => sendTpl(res, 'food-korea.html'));
app.get('/import-guide', (req, res) => sendTpl(res, 'import-guide.html'));

// ── Tiện ích/cẩm nang cho người thường (size, du lịch, mua hàng Hàn) ─────────
app.get('/size-korea',     (req, res) => sendTpl(res, 'size-korea.html'));
app.get('/travel-korea',   (req, res) => sendTpl(res, 'travel-korea.html'));
app.get('/shopping-korea', (req, res) => sendTpl(res, 'shopping-korea.html'));
app.get('/ten-tieng-han',  (req, res) => sendTpl(res, 'korean-name.html'));
app.get('/nguoi-viet-o-han', (req, res) => sendTpl(res, 'nguoi-viet-o-han.html'));

// ── Trang tra cứu thông quan (UNI-PASS) — SEO đa ngôn ngữ (vi/en/ko) ──────────
const TRACKING_SEO = {
  vi: {
    title: 'Tra cứu thông quan Hàn Quốc theo số vận đơn (UNI-PASS) | Vietnam - Korea Logistics',
    desc:  'Tra cứu tiến trình thông quan hàng nhập khẩu Hàn Quốc theo số vận đơn HAWB hoặc mã quản lý hàng hóa — dữ liệu trực tiếp từ Hải quan Hàn Quốc (UNI-PASS). Hỗ trợ quét hàng loạt từ Excel, cho logistics Việt - Hàn.',
    kw:    'tra cứu thông quan Hàn Quốc, UNI-PASS, tra cứu vận đơn Hàn Quốc, HAWB, thông quan hàng nhập khẩu, logistics Việt Hàn, mã quản lý hàng hóa',
    locale: 'vi_VN', canon: '',
  },
  en: {
    title: 'Korea customs clearance tracking by B/L number (UNI-PASS) | Vietnam - Korea Logistics',
    desc:  'Track Korea import customs clearance progress by HAWB or cargo management number — data directly from Korea Customs (UNI-PASS). Batch lookup from Excel for Vietnam - Korea logistics.',
    kw:    'Korea customs tracking, UNI-PASS, cargo clearance Korea, HAWB lookup, import clearance status, Vietnam Korea logistics, cargo management number',
    locale: 'en_US', canon: '?lang=en',
  },
  ko: {
    title: '운송장 번호로 한국 통관 진행정보 조회 (UNI-PASS) | Vietnam - Korea Logistics',
    desc:  'HAWB 또는 화물관리번호로 한국 수입 통관 진행정보를 조회합니다. 관세청(UNI-PASS) 직접 연동, 엑셀 대량 조회 지원. 베트남-한국 물류 서비스.',
    kw:    '화물통관진행정보, UNI-PASS, 통관조회, HAWB 조회, 수입통관, 화물관리번호, 베트남 한국 물류',
    locale: 'ko_KR', canon: '?lang=ko',
  },
};
app.get('/tracking', (req, res) => {
  const lang = ['vi', 'en', 'ko'].includes(req.query.lang) ? req.query.lang : 'vi';
  const s = TRACKING_SEO[lang];
  sendTpl(res, 'tracking.html', {
    __LANG__: lang, __TITLE__: s.title, __DESC__: s.desc,
    __KEYWORDS__: s.kw, __LOCALE__: s.locale, __CANON__: s.canon,
  });
});

// ── Trang riêng theo công ty — mỗi công ty 1 account + 1 file để tuỳ biến ────
// VC24 Global: chỉ account 'vhpro' mới vào được. Bản sao của /tracking để sau
// này sửa format Excel / cách xử lý riêng mà không ảnh hưởng trang chung.
// Trung tâm điều khiển VC24 (hub) — vận hành VC24 (isOps); phần kế toán ẩn nếu không phải VC24
app.get('/vc24global-main', requireAuth, (req, res) => {
  if (!isOps(userFromReq(req))) return res.redirect('/');
  sendTpl(res, 'vc24global-main.html');
});
app.get('/vc24global', requireAuth, (req, res) => {
  if (!isOps(userFromReq(req))) return res.redirect('/');
  sendTpl(res, 'vc24global.html');
});
// Kế toán & công nợ VC24 Global — nhóm account VC24
app.get('/vc24/ke-toan', requireAuth, (req, res) => {
  if (!isVC24(userFromReq(req))) return res.redirect('/');
  sendTpl(res, 'ketoan.html');
});
// CargoLedger — đối soát vận đơn (MAWB/HAWB) + công nợ khách gửi (demo, lưu trên trình duyệt)
// Internal finance module: require VC24 authorization on page and data APIs.
app.get('/vc24/cargoledger', requireAuth, (req, res) => {
  if (!isVC24(userFromReq(req))) return res.redirect('/');
  sendTpl(res, 'cargoledger.html');
});
// Dữ liệu demo cho CargoLedger (demo, chỉ số MAWB/HAWB + phí, không có tên/địa chỉ khách)
// Original 12/12 operational demo is kept in private Redis, NOT in the public repository.
// This key is immutable deployment seed data and separate from the live db/saved keys.
const CARGO_ARCHIVE_DEMO_KEY = 'vc24:cargo:demo:release-20261212';
app.get('/vc24/cargoledger/data.json', requireAuth, requireVC24, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (useRedis) {
    const data = gzUnpack(await redisGet(CARGO_ARCHIVE_DEMO_KEY), null);
    if (!data || !Array.isArray(data.flights) || !Array.isArray(data.packages)) {
      return res.status(503).json({ ok: false, message: 'Protected CargoLedger demo data is unavailable' });
    }
    return res.json(data);
  }
  // Only local development without Redis gets the synthetic fixture, never real shipment records.
  return res.type('application/json').sendFile(path.join(__dirname, 'views', 'cargoledger-data.json'));
});

// ── CargoLedger: lưu trạng thái DÙNG CHUNG trên Redis — namespace riêng vc24:cargo:*
//    (tách hoàn toàn khỏi dữ liệu Kế toán vc24:ketoan:*). db = dữ liệu nhập từ Excel
//    {flights,packages,source}; saved = {weights,payments,mapping,rules,ruleOverrides,ruleHistory}.
//    Require authentication and the VC24 accounting role; never expose or mutate cargo data anonymously.
const CK = { db: 'vc24:cargo:db', saved: 'vc24:cargo:saved' };
app.get('/api/cargoledger/state', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: true, redis: false, db: null, saved: null });
  const [dbRaw, savedRaw] = await Promise.all([redisGet(CK.db), redisGet(CK.saved)]);
  res.json({ ok: true, redis: true, db: gzUnpack(dbRaw, null), saved: gzUnpack(savedRaw, null) });
});
app.post('/api/cargoledger/saved', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const saved = req.body && typeof req.body.saved === 'object' ? req.body.saved : null;
  if (!saved) return res.json({ ok: false, message: 'no saved' });
  const ok = await redisSet(CK.saved, gzPack(saved));
  res.json({ ok });
});
app.post('/api/cargoledger/db', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const d = req.body && req.body.db;
  if (!d || !Array.isArray(d.flights) || !Array.isArray(d.packages)) return res.json({ ok: false, message: 'bad db' });
  const ok = await redisSet(CK.db, gzPack({ flights: d.flights, packages: d.packages, source: d.source || null }));
  res.json({ ok });
});
app.post('/api/cargoledger/db/reset', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const ok = await redisSet(CK.db, gzPack(null));
  res.json({ ok });
});

// ── API lưu trữ dữ liệu kế toán VC24 (Redis) — chỉ account 'vhpro' ───────────
function requireVC24(req, res, next) {
  if (!isVC24(userFromReq(req))) return res.status(403).json({ ok: false, message: 'forbidden' });
  next();
}
const VK = { orders: 'vc24:ketoan:orders', cfg: 'vc24:ketoan:cfg', ledger: 'vc24:ketoan:ledger',
  draft: 'vc24:ketoan:draft', uploads: 'vc24:ketoan:uploads', log: 'vc24:ketoan:log', rates: 'vc24:ketoan:rates' };
// nén chung cho mọi JSON
function gzPack(o) { try { return 'gz:' + zlib.gzipSync(Buffer.from(JSON.stringify(o), 'utf8')).toString('base64'); } catch { return JSON.stringify(o); } }
function gzUnpack(s, d) { if (!s) return d; try { const j = (typeof s === 'string' && s.startsWith('gz:')) ? zlib.gunzipSync(Buffer.from(s.slice(3), 'base64')).toString('utf8') : s; return JSON.parse(j); } catch { return d; } }
// Ghi nhật ký thao tác (bounded)
async function vcLog(action, detail, user) {
  if (!useRedis) return;
  let log = gzUnpack(await redisGet(VK.log), []); if (!Array.isArray(log)) log = [];
  log.push({ at: new Date().toISOString(), user: String(user || ''), action: String(action || ''), detail: String(detail || '') });
  if (log.length > 1500) log = log.slice(-1500);
  await redisSet(VK.log, gzPack(log));
}
const isPaidPay = p => String(p || '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/gi, 'd').toUpperCase().trim() === 'DA TT';
const VC24_EDITABLE = new Set(['date','status','cust','pay','note','rcv','rcvPh','addr','region','weight','price','won','vnd','phuPhi','phuPhiWon','ship','ghiChu','staff','paidDate','week']);
const keyOf = r => r && (r.key || r.pkg);
const VC_EMPTY = () => ({ rows: [], fileName: '', uploadedAt: null });
// Nén (gzip→base64) để khối dữ liệu nhỏ hơn nhiều lần, tránh vượt giới hạn ghi của Redis
function vcPack(o) {
  const json = JSON.stringify(o);
  try { return 'gz:' + zlib.gzipSync(Buffer.from(json, 'utf8')).toString('base64'); }
  catch { return json; }
}
function vcUnpack(s) {
  if (!s) return VC_EMPTY();
  try {
    const json = (typeof s === 'string' && s.startsWith('gz:'))
      ? zlib.gunzipSync(Buffer.from(s.slice(3), 'base64')).toString('utf8') : s;
    const o = JSON.parse(json);
    return (o && Array.isArray(o.rows)) ? o : VC_EMPTY();
  } catch { return VC_EMPTY(); }
}
async function vcLoadOrders() { return vcUnpack(await redisGet(VK.orders)); }
const vcSaveOrders = o => redisSet(VK.orders, vcPack(o));   // trả về true/false (ghi thành công?)

app.get('/api/vc24/data', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: true, redis: false, rows: [], cfg: {} });
  const [o, cfg, ledg, drf, rt] = await Promise.all([vcLoadOrders(), redisGet(VK.cfg), redisGet(VK.ledger), redisGet(VK.draft), redisGet(VK.rates)]);
  let c = {}; try { c = cfg ? JSON.parse(cfg) : {}; } catch { /* ok */ }
  let ledger = {}; try { ledger = ledg ? JSON.parse(ledg) : {}; } catch { /* ok */ }
  let rates = {}; try { rates = rt ? JSON.parse(rt) : {}; } catch { /* ok */ }
  const draft = gzUnpack(drf, null);
  res.json({ ok: true, redis: true, rows: o.rows, fileName: o.fileName, uploadedAt: o.uploadedAt, cfg: c, ledger, draft, rates, me: userFromReq(req) });
});

// Giá vận chuyển/kg theo khu vực cho từng tuần
app.post('/api/vc24/rates', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { week, rates } = req.body || {};
  if (!/^\d{4}-W\d{2}$/.test(String(week || ''))) return res.json({ ok: false, reason: 'week' });
  let all = {}; try { const s = await redisGet(VK.rates); if (s) all = JSON.parse(s); } catch { /* ok */ }
  const clean = {};
  if (rates && typeof rates === 'object') for (const k of Object.keys(rates)) { const v = Math.round(Number(rates[k]) || 0); if (v > 0) clean[k] = v; }
  all[week] = clean;
  const ok = await redisSet(VK.rates, JSON.stringify(all));
  if (!ok) return res.json({ ok: false, reason: 'save' });
  await vcLog('rates', `Cài giá VC tuần ${week}: ${Object.entries(clean).map(([k, v]) => k + '=' + v).join(', ') || '(trống)'}`, userFromReq(req));
  res.json({ ok: true });
});

// Thu tiền theo SỐ TIỀN (hỗ trợ trả từng phần) + ghi lịch sử
app.post('/api/vc24/payment', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { cust, amount, amountVnd, date, settleAll, settleAllVnd, srcVnd, rate, payKeys, payItems } = req.body || {};
  const amt = Math.round(Number(amount) || 0);
  const amtVnd = Math.round(Number(amountVnd) || 0);
  const srcVndN = Math.round(Number(srcVnd) || 0);   // VND khách trả (quy ra Won để trả nợ Won)
  const rateN = Number(rate) || 0;                    // tỷ giá 1₩ = ? ₫
  // Thu theo ĐƠN ĐÃ CHỌN: chỉ gạch đúng các đơn trong payKeys (dùng cho KH gộp như KH LẺ).
  const payKeySet = Array.isArray(payKeys) && payKeys.length ? new Set(payKeys.map(String)) : null;
  // Thu theo SỐ TIỀN TỪNG ĐƠN (payItems): áp đúng số cho mỗi đơn.
  const payItemMap = (Array.isArray(payItems) && payItems.length)
    ? new Map(payItems.map(it => [String(it && it.key), { won: Math.round(Number(it && it.won) || 0), vnd: Math.round(Number(it && it.vnd) || 0) }]))
    : null;
  if (!cust || (amt <= 0 && amtVnd <= 0)) return res.json({ ok: false, message: 'bad' });
  const o = await vcLoadOrders();
  let ledger = {}; try { const s = await redisGet(VK.ledger); if (s) ledger = JSON.parse(s); } catch { /* ok */ }
  const led = ledger[cust] || { credit: 0, history: [] };
  const wonAmt = r => (Number(r.won) || 0) + (Number(r.phuPhiWon) || 0);   // tiền hàng + phụ phí KRW
  const vndAmt = r => (Number(r.vnd) || 0) + (Number(r.phuPhi) || 0);      // tiền hàng + phụ phí VND
  const byDate = (a, b) => String(a.date).localeCompare(String(b.date));
  let marked = 0; const markedKeys = [];

  if (payItemMap) {
    // ── Thu THEO SỐ TIỀN TỪNG ĐƠN: áp đúng số cho mỗi đơn (trả đủ -> gạch, thiếu -> trả 1 phần) ──
    for (const r of o.rows) {
      if (r.cust !== cust || isPaidPay(r.pay)) continue;
      const v = payItemMap.get(keyOf(r));
      if (!v || (v.won <= 0 && v.vnd <= 0)) continue;
      if (v.won > 0) r.paidPartial = (Number(r.paidPartial) || 0) + v.won;
      if (v.vnd > 0) r.paidPartialVnd = (Number(r.paidPartialVnd) || 0) + v.vnd;
      const remW = wonAmt(r) - (Number(r.paidPartial) || 0);
      const remV = vndAmt(r) - (Number(r.paidPartialVnd) || 0);
      if (remW <= 0 && remV <= 0) { r.pay = 'ĐÃ TT'; if (date) r.paidDate = String(date); delete r.paidPartial; delete r.paidPartialVnd; marked++; markedKeys.push(keyOf(r)); }
    }
  } else {
  // ── Thu Won: gạch đơn theo CÒN LẠI = tiền đơn − đã trả 1 phần (paidPartial) ──
  const sumPartW = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay)).reduce((s, r) => s + (Number(r.paidPartial) || 0), 0);
  // Chế độ chọn đơn: chỉ dùng số vừa trả (amt). Cả khách: cộng thêm dư CHƯA phân bổ (đã trừ phần đã trả 1 phần).
  let credit = payKeySet ? amt : (Math.max(0, (led.history || []).reduce((s, h) => s + (Number(h.amount) || 0), 0)
    - o.rows.filter(r => r.cust === cust && isPaidPay(r.pay)).reduce((s, r) => s + wonAmt(r), 0) - sumPartW) + amt);
  if (amt > 0) {
    const wonOrders = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay) && wonAmt(r) > 0 && (!payKeySet || payKeySet.has(keyOf(r)))).sort(byDate);
    for (const r of wonOrders) {
      const remaining = wonAmt(r) - (Number(r.paidPartial) || 0);
      if (remaining <= 0) continue;
      if (credit >= remaining) { r.pay = 'ĐÃ TT'; if (date) r.paidDate = String(date); delete r.paidPartial; credit -= remaining; marked++; markedKeys.push(keyOf(r)); }
      else if (credit > 0) { r.paidPartial = (Number(r.paidPartial) || 0) + credit; credit = 0; }   // trả 1 phần -> đơn còn nợ phần còn lại
    }
  }

  // ── Thu VND: gạch đơn theo CÒN LẠI = tiền đơn − đã trả 1 phần (paidPartialVnd) ──
  const sumPartV = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay)).reduce((s, r) => s + (Number(r.paidPartialVnd) || 0), 0);
  let creditVnd = payKeySet ? amtVnd : (Math.max(0, (led.history || []).reduce((s, h) => s + (Number(h.amountVnd) || 0), 0)
    - o.rows.filter(r => r.cust === cust && isPaidPay(r.pay)).reduce((s, r) => s + vndAmt(r), 0) - sumPartV) + amtVnd);
  if (amtVnd > 0) {
    const vndOrders = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay) && vndAmt(r) > 0 && (!payKeySet || payKeySet.has(keyOf(r)))).sort(byDate);
    for (const r of vndOrders) {
      const remaining = vndAmt(r) - (Number(r.paidPartialVnd) || 0);
      if (remaining <= 0) continue;
      if (creditVnd >= remaining) { r.pay = 'ĐÃ TT'; if (date) r.paidDate = String(date); delete r.paidPartialVnd; creditVnd -= remaining; marked++; markedKeys.push(keyOf(r)); }
      else if (creditVnd > 0) { r.paidPartialVnd = (Number(r.paidPartialVnd) || 0) + creditVnd; creditVnd = 0; }
    }
  }
  }

  led.history = led.history || [];
  const histEntry = { date: String(date || ''), amount: amt, amountVnd: amtVnd, marked, keys: markedKeys, at: new Date().toISOString() };
  // Dư (credit) = tổng đã nhận (gồm lần này) − tiền đơn 'Đã TT' − phần đã trả 1 phần (đã phân bổ cho đơn còn nợ).
  const recvW = (led.history || []).reduce((s, h) => s + (Number(h.amount) || 0), 0) + amt;
  const recvV = (led.history || []).reduce((s, h) => s + (Number(h.amountVnd) || 0), 0) + amtVnd;
  const paidW = o.rows.filter(r => r.cust === cust && isPaidPay(r.pay)).reduce((s, r) => s + wonAmt(r), 0);
  const paidV = o.rows.filter(r => r.cust === cust && isPaidPay(r.pay)).reduce((s, r) => s + vndAmt(r), 0);
  const partW = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay)).reduce((s, r) => s + (Number(r.paidPartial) || 0), 0);
  const partV = o.rows.filter(r => r.cust === cust && !isPaidPay(r.pay)).reduce((s, r) => s + (Number(r.paidPartialVnd) || 0), 0);
  // Dư (trả thừa) phải TRỪ nợ cũ (surcharge) và CỘNG đền bù — khớp custBalWon ở client. Tránh báo "dư" sai khi khách mới trả nợ cũ.
  const chargesAllW = o.rows.filter(r => r.cust === cust).reduce((s, r) => s + wonAmt(r), 0);
  const chargesAllV = o.rows.filter(r => r.cust === cust).reduce((s, r) => s + vndAmt(r), 0);
  const surW = Number(led.surcharge) || 0, surV = Number(led.surchargeVnd) || 0;
  const compW = Number(led.comp) || 0, compV = Number(led.compVnd) || 0;
  led.credit = Math.max(0, recvW - (chargesAllW + surW - compW)); led.creditVnd = Math.max(0, recvV - (chargesAllV + surV - compV));
  credit = led.credit; creditVnd = led.creditVnd;   // trả về cho client hiển thị "dư"
  if (srcVndN > 0 && rateN > 0) { histEntry.srcVnd = srcVndN; histEntry.rate = rateN; }   // ghi lại: Won này quy từ VND @ tỷ giá
  led.history.push(histEntry);
  ledger[cust] = led;
  const ordersBlob = vcPack(o);
  const ledgerBlob = JSON.stringify(ledger);
  const ordKB = Math.round(Buffer.byteLength(ordersBlob, 'utf8') / 1024);
  const ledKB = Math.round(Buffer.byteLength(ledgerBlob, 'utf8') / 1024);
  const r1 = await redisSetX(VK.orders, ordersBlob);
  const r2 = await redisSetX(VK.ledger, ledgerBlob);
  if (!r1.ok || !r2.ok) {
    console.log('[payment save fail]', cust, 'orders', ordKB + 'KB', 'st=' + r1.status, r1.body, '| ledger', ledKB + 'KB', 'st=' + r2.status, r2.body);
    return res.json({ ok: false, reason: 'save', ordKB, ledKB, ordStatus: r1.status, ledStatus: r2.status, ordBody: r1.body, ledBody: r2.body });
  }
  const parts = []; if (amt > 0) parts.push(`₩${amt.toLocaleString('en-US')}`); if (amtVnd > 0) parts.push(`${amtVnd.toLocaleString('en-US')}đ`);
  await vcLog('payment', `Thu ${parts.join(' + ')} của ${cust} (gạch ${marked} đơn)`, userFromReq(req));
  res.json({ ok: true, marked, credit, creditVnd });
});

// Phí phát sinh theo khách hàng (KRW + VND) — ghi trên hóa đơn, lưu lại
app.post('/api/vc24/surcharge', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { cust, amount, amountVnd, note } = req.body || {};
  if (!cust) return res.json({ ok: false, message: 'bad' });
  let ledger = {}; try { const s = await redisGet(VK.ledger); if (s) ledger = JSON.parse(s); } catch { /* ok */ }
  const { comp, compVnd, compNote, compItems } = req.body || {};
  const led = ledger[cust] || { credit: 0, history: [] };
  led.surcharge = Math.round(Number(amount) || 0);
  led.surchargeVnd = Math.round(Number(amountVnd) || 0);
  led.surchargeNote = String(note || '').slice(0, 200);
  // Đền bù hàng vỡ/hỏng (công ty trả khách) — TRỪ vào công nợ. Hỗ trợ NHIỀU khoản (compItems).
  if (Array.isArray(compItems)) {
    const items = compItems
      .map(it => ({ won: Math.round(Number(it && it.won) || 0), vnd: Math.round(Number(it && it.vnd) || 0), note: String((it && it.note) || '').slice(0, 200) }))
      .filter(it => it.won || it.vnd || it.note);
    led.compItems = items;
    led.comp = items.reduce((s, it) => s + it.won, 0);          // tổng (giữ để tương thích)
    led.compVnd = items.reduce((s, it) => s + it.vnd, 0);
    led.compNote = items.map(it => it.note).filter(Boolean).join(' · ').slice(0, 300);
  } else {   // client cũ gửi 1 khoản
    if (comp !== undefined) led.comp = Math.round(Number(comp) || 0);
    if (compVnd !== undefined) led.compVnd = Math.round(Number(compVnd) || 0);
    if (compNote !== undefined) led.compNote = String(compNote || '').slice(0, 200);
  }
  ledger[cust] = led;
  const ok = await redisSet(VK.ledger, JSON.stringify(ledger));
  if (!ok) return res.json({ ok: false, reason: 'save' });
  await vcLog('surcharge', `Nợ cũ/Đền bù ${cust}: nợ cũ ₩${led.surcharge.toLocaleString('en-US')}+${led.surchargeVnd.toLocaleString('en-US')}đ · đền bù ₩${(led.comp||0).toLocaleString('en-US')}+${(led.compVnd||0).toLocaleString('en-US')}đ`, userFromReq(req));
  res.json({ ok: true });
});

// Sửa 1 dòng lịch sử thanh toán — ghi log (thời điểm + lý do) ngay trong dòng đó
app.post('/api/vc24/payment-edit', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { cust, at, amount, amountVnd, date, reason } = req.body || {};
  if (!cust || !at || !String(reason || '').trim()) return res.json({ ok: false, reason: 'bad' });
  let ledger = {}; try { const s = await redisGet(VK.ledger); if (s) ledger = JSON.parse(s); } catch { /* ok */ }
  const led = ledger[cust];
  if (!led || !Array.isArray(led.history)) return res.json({ ok: false, reason: 'notfound' });
  const e = led.history.find(h => h.at === at);
  if (!e) return res.json({ ok: false, reason: 'notfound' });
  const oldAmt = Number(e.amount) || 0, oldVnd = Number(e.amountVnd) || 0, oldDate = e.date || '';
  const newAmt = Math.round(Number(amount) || 0), newVnd = Math.round(Number(amountVnd) || 0), newDate = String(date || e.date || '');
  led.credit = (Number(led.credit) || 0) + (newAmt - oldAmt);       // điều chỉnh dư Won theo chênh lệch
  led.creditVnd = (Number(led.creditVnd) || 0) + (newVnd - oldVnd); // điều chỉnh dư VND theo chênh lệch
  e.amount = newAmt; e.amountVnd = newVnd; e.date = newDate;
  e.edits = e.edits || [];
  e.edits.push({ at: new Date().toISOString(), by: userFromReq(req), oldAmount: oldAmt, newAmount: newAmt, oldVnd, newVnd, oldDate, newDate, reason: String(reason).slice(0, 300) });
  ledger[cust] = led;
  const ok = await redisSet(VK.ledger, JSON.stringify(ledger));
  if (!ok) return res.json({ ok: false, reason: 'save' });
  const chg = [`₩${oldAmt.toLocaleString('en-US')}→₩${newAmt.toLocaleString('en-US')}`];
  if (oldVnd || newVnd) chg.push(`${oldVnd.toLocaleString('en-US')}đ→${newVnd.toLocaleString('en-US')}đ`);
  await vcLog('payment-edit', `Sửa lịch sử thu ${cust}: ${chg.join(', ')} — ${String(reason).slice(0, 120)}`, userFromReq(req));
  res.json({ ok: true });
});

// Xóa 1 dòng thu — bỏ gạch các đơn của lần thu đó, tính lại dư (credit)
app.post('/api/vc24/payment-delete', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { cust, at } = req.body || {};
  if (!cust || !at) return res.json({ ok: false, reason: 'bad' });
  let ledger = {}; try { const s = await redisGet(VK.ledger); if (s) ledger = JSON.parse(s); } catch { /* ok */ }
  const led = ledger[cust];
  if (!led || !Array.isArray(led.history)) return res.json({ ok: false, reason: 'notfound' });
  const i = led.history.findIndex(h => h.at === at);
  if (i < 0) return res.json({ ok: false, reason: 'notfound' });
  const entry = led.history[i];
  const o = await vcLoadOrders();
  const keys = new Set(entry.keys || []);
  o.rows.forEach(r => { if (r.cust === cust && keys.has(keyOf(r)) && isPaidPay(r.pay)) { r.pay = 'CHƯA TT'; r.paidDate = ''; } });
  led.history.splice(i, 1);
  // tính lại dư = tổng đã nhận - tổng won đơn còn Đã TT
  const totalRecv = led.history.reduce((s, h) => s + (Number(h.amount) || 0), 0);
  const paidWon = o.rows.filter(r => r.cust === cust && isPaidPay(r.pay)).reduce((s, r) => s + (Number(r.won) || 0) + (Number(r.phuPhiWon) || 0), 0);
  led.credit = Math.max(0, totalRecv - paidWon);
  ledger[cust] = led;
  const s1 = await vcSaveOrders(o);
  const s2 = await redisSet(VK.ledger, JSON.stringify(ledger));
  if (!s1 || !s2) return res.json({ ok: false, reason: 'save' });
  await vcLog('payment-delete', `Xóa 1 dòng thu của ${cust}: ₩${(Number(entry.amount) || 0).toLocaleString('en-US')} (bỏ gạch ${keys.size} đơn)`, userFromReq(req));
  res.json({ ok: true });
});

// Upload = GỘP theo Mã kiện (key). Trùng -> bỏ qua, báo lại danh sách trùng.
app.post('/api/vc24/upload', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { fileName, rows } = req.body || {};
  if (!Array.isArray(rows)) return res.json({ ok: false, message: 'no rows' });
  const o = await vcLoadOrders();
  const existing = new Set(o.rows.map(keyOf).filter(Boolean));
  let added = 0; const dup = [];
  for (const r of rows) {
    const k = keyOf(r);
    if (k && existing.has(k)) { dup.push(k); continue; }
    if (k) existing.add(k);
    o.rows.push(r); added++;
  }
  o.fileName = String(fileName || o.fileName || ''); o.uploadedAt = new Date().toISOString();
  const saved = await vcSaveOrders(o);
  if (!saved) return res.json({ ok: false, reason: 'save', message: 'Lưu thất bại — kho dữ liệu có thể đã quá lớn.' });
  res.json({ ok: true, added, dup, total: o.rows.length });
});

// ── Lưu BẢN NHÁP (chưa vào dữ liệu tổng) ────────────────────────────────────
app.post('/api/vc24/draft', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { fileName, rows } = req.body || {};
  if (!Array.isArray(rows)) return res.json({ ok: false, message: 'no rows' });
  const ok = await redisSet(VK.draft, gzPack({ fileName: String(fileName || ''), at: new Date().toISOString(), rows }));
  res.json({ ok, count: rows.length });
});
app.post('/api/vc24/draft/clear', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const ok = await redisSet(VK.draft, gzPack(null));
  res.json({ ok });
});

// ── ĐẨY nháp lên dữ liệu tổng (cần mật khẩu) + lưu lịch sử upload + nhật ký ──
app.post('/api/vc24/commit', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { week } = req.body || {};
  const wk = /^\d{4}-W\d{2}$/.test(String(week || '')) ? String(week) : '';
  const draft = gzUnpack(await redisGet(VK.draft), null);
  if (!draft || !Array.isArray(draft.rows) || !draft.rows.length) return res.json({ ok: false, reason: 'empty' });
  const o = await vcLoadOrders();
  const existing = new Set(o.rows.map(keyOf).filter(Boolean));
  let added = 0; const dup = [];
  for (const r of draft.rows) { const k = keyOf(r); if (k && existing.has(k)) { dup.push(k); continue; } if (k) existing.add(k); if (wk) r.week = wk; o.rows.push(r); added++; }
  o.fileName = draft.fileName || o.fileName || ''; o.uploadedAt = new Date().toISOString();
  const saved = await vcSaveOrders(o);
  if (!saved) return res.json({ ok: false, reason: 'save' });
  const id = Date.now().toString();
  await redisSet(VK.uploads + ':' + id, gzPack({ id, fileName: draft.fileName, week: wk, at: new Date().toISOString(), added, rows: draft.rows }));
  let idx = gzUnpack(await redisGet(VK.uploads), []); if (!Array.isArray(idx)) idx = [];
  idx.push({ id, fileName: draft.fileName, week: wk, at: new Date().toISOString(), added, total: draft.rows.length, dup: dup.length });
  if (idx.length > 60) { for (const d of idx.slice(0, idx.length - 60)) await redisSet(VK.uploads + ':' + d.id, gzPack(null)); idx = idx.slice(-60); }
  await redisSet(VK.uploads, gzPack(idx));
  await redisSet(VK.draft, gzPack(null));
  await vcLog('commit', `Đẩy lên tổng: +${added} đơn${wk ? ` [${wk}]` : ''}${dup.length ? `, ${dup.length} trùng bỏ qua` : ''} (file ${draft.fileName || '-'})`, userFromReq(req));
  res.json({ ok: true, added, dup, total: o.rows.length });
});

// Lịch sử (danh sách upload + nhật ký thao tác)
app.get('/api/vc24/history', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: true, redis: false, uploads: [], log: [] });
  const uploads = gzUnpack(await redisGet(VK.uploads), []);
  const log = gzUnpack(await redisGet(VK.log), []);
  res.json({ ok: true, uploads: Array.isArray(uploads) ? uploads : [], log: Array.isArray(log) ? log : [] });
});
// Lấy lại 1 file đã upload để tải về
app.get('/api/vc24/upload-file', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const rec = gzUnpack(await redisGet(VK.uploads + ':' + String(req.query.id || '')), null);
  if (!rec) return res.json({ ok: false, message: 'not found' });
  res.json({ ok: true, fileName: rec.fileName, at: rec.at, rows: rec.rows || [] });
});

// Sửa 1 ô dữ liệu (lưu online)
app.post('/api/vc24/edit', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { key, field, value } = req.body || {};
  if (!key || !VC24_EDITABLE.has(field)) return res.json({ ok: false, message: 'bad field' });
  const o = await vcLoadOrders();
  const row = o.rows.find(r => keyOf(r) === key);
  if (!row) return res.json({ ok: false, message: 'not found' });
  const old = row[field];
  row[field] = value;
  const saved = await vcSaveOrders(o);
  if (saved && String(old ?? '') !== String(value ?? ''))
    await vcLog('edit', `Sửa đơn ${key} · ${field}: "${String(old ?? '')}" → "${String(value ?? '')}"`, userFromReq(req));
  res.json({ ok: saved, reason: saved ? undefined : 'save' });
});

// Lưu cả 1 dòng (sửa từ popup) — chỉ ghi các trường được phép
app.post('/api/vc24/save', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { key, row } = req.body || {};
  if (!key || !row || typeof row !== 'object') return res.json({ ok: false, message: 'bad' });
  const o = await vcLoadOrders();
  const cur = o.rows.find(r => keyOf(r) === key);
  if (!cur) return res.json({ ok: false, message: 'not found' });
  const changes = [];
  for (const f of VC24_EDITABLE) {
    if (Object.prototype.hasOwnProperty.call(row, f) && String(cur[f] ?? '') !== String(row[f] ?? '')) {
      changes.push(`${f}: "${String(cur[f] ?? '')}"→"${String(row[f] ?? '')}"`);
      cur[f] = row[f];
    }
  }
  const saved = await vcSaveOrders(o);
  if (saved && changes.length) await vcLog('edit', `Sửa đơn ${key} · ${changes.join('; ')}`, userFromReq(req));
  res.json({ ok: saved, reason: saved ? undefined : 'save' });
});

// Cập nhật trạng thái thanh toán cho NHIỀU đơn cùng lúc (thu tiền)
app.post('/api/vc24/bulkpay', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { keys, pay, paidDate } = req.body || {};
  if (!Array.isArray(keys) || !keys.length) return res.json({ ok: false, message: 'no keys' });
  const set = new Set(keys); const val = String(pay == null ? 'ĐÃ TT' : pay);
  const o = await vcLoadOrders(); let n = 0;
  o.rows.forEach(r => { if (set.has(keyOf(r))) { r.pay = val; if (paidDate != null) r.paidDate = String(paidDate); n++; } });
  const saved = await vcSaveOrders(o);
  if (saved && n) await vcLog('bulkpay', `Cập nhật TT ${n} đơn → "${val}"${paidDate ? ` (ngày thu ${paidDate})` : ''}`, userFromReq(req));
  res.json({ ok: saved, updated: n, reason: saved ? undefined : 'save' });
});

// Xóa 1 đơn — bắt buộc đúng mật khẩu tài khoản
app.post('/api/vc24/delete', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { key, password } = req.body || {};
  const user = userFromReq(req);
  if (!password || !(await verifyPassword(user, password))) return res.json({ ok: false, reason: 'password' });
  if (!key) return res.json({ ok: false });
  const o = await vcLoadOrders();
  const before = o.rows.length;
  o.rows = o.rows.filter(r => keyOf(r) !== key);
  if (o.rows.length === before) return res.json({ ok: false, reason: 'notfound' });
  const saved = await vcSaveOrders(o);
  if (saved) await vcLog('delete', 'Xóa đơn ' + key, userFromReq(req));
  res.json({ ok: saved, reason: saved ? undefined : 'save' });
});

// XÓA TOÀN BỘ dữ liệu (kiện hàng + công nợ) — mật khẩu + xác nhận chính xác
app.post('/api/vc24/reset', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { password, confirm } = req.body || {};
  const user = userFromReq(req);
  if (!password || !(await verifyPassword(user, password))) return res.json({ ok: false, reason: 'password' });
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/gi, 'd').toUpperCase().replace(/\s+/g, ' ').trim();
  if (norm(confirm) !== 'TOI DONG Y XOA') return res.json({ ok: false, reason: 'confirm' });
  const s1 = await vcSaveOrders({ rows: [], fileName: '', uploadedAt: null });
  const s2 = await redisSet(VK.ledger, '{}');
  await redisSet(VK.draft, gzPack(null));
  if (s1 && s2) await vcLog('reset', 'Xóa TOÀN BỘ dữ liệu kế toán', userFromReq(req));
  res.json({ ok: s1 && s2 });
});

// Xóa dữ liệu 1 TUẦN (bảo vệ như reset: mật khẩu + "tôi đồng ý xóa")
function vcParseDate(s) { const m = String(s || '').match(/(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})/); if (!m) return null; let y = +m[3]; if (y < 100) y += 2000; const d = new Date(Date.UTC(y, (+m[2]) - 1, +m[1])); return isNaN(d) ? null : d; }
function vcIsoWeek(d) { const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())); const day = (t.getUTCDay() + 6) % 7; t.setUTCDate(t.getUTCDate() - day + 3); const firstThu = new Date(Date.UTC(t.getUTCFullYear(), 0, 4)); const w = 1 + Math.round(((t - firstThu) / 86400000 - 3 + ((firstThu.getUTCDay() + 6) % 7)) / 7); return t.getUTCFullYear() + '-W' + String(w).padStart(2, '0'); }
function vcWeekKey(r) { if (r && /^\d{4}-W\d{2}$/.test(r.week || '')) return r.week; const d = vcParseDate(r && r.date); return d ? vcIsoWeek(d) : ''; }
app.post('/api/vc24/week-delete', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const { week, password, confirm } = req.body || {};
  const user = userFromReq(req);
  if (!password || !(await verifyPassword(user, password))) return res.json({ ok: false, reason: 'password' });
  const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/gi, 'd').toUpperCase().replace(/\s+/g, ' ').trim();
  if (norm(confirm) !== 'TOI DONG Y XOA') return res.json({ ok: false, reason: 'confirm' });
  if (!/^\d{4}-W\d{2}$/.test(String(week || ''))) return res.json({ ok: false, reason: 'week' });
  const o = await vcLoadOrders();
  const before = o.rows.length;
  o.rows = o.rows.filter(r => vcWeekKey(r) !== week);
  const removed = before - o.rows.length;
  o.uploadedAt = new Date().toISOString();
  const saved = await vcSaveOrders(o);
  if (!saved) return res.json({ ok: false, reason: 'save' });
  await vcLog('week-delete', `Xóa dữ liệu tuần ${week}: ${removed} đơn`, userFromReq(req));
  res.json({ ok: true, removed });
});

app.post('/api/vc24/cfg', requireAuth, requireVC24, async (req, res) => {
  if (!useRedis) return res.json({ ok: false, redis: false });
  const cfg = (req.body && req.body.cfg) || {};
  const ok = await redisSet(VK.cfg, JSON.stringify(cfg));
  res.json({ ok });
});

// ── robots.txt + sitemap.xml (cho Google index) ──────────────────────────────
const SITE = BASE_URL;
app.get('/robots.txt', (req, res) => {
  res.type('text/plain').send(
    `User-agent: *\nAllow: /\nAllow: /about\nAllow: /tracking\nAllow: /tracking-info\nAllow: /customs-guide\nAllow: /tools\nAllow: /pccc\nAllow: /food-korea\nAllow: /import-guide\nAllow: /size-korea\nAllow: /travel-korea\nAllow: /shopping-korea\nAllow: /ten-tieng-han\nAllow: /nguoi-viet-o-han\nDisallow: /api/\nDisallow: /shipping\nDisallow: /vc24global\nDisallow: /vc24/\nDisallow: /login\nDisallow: /vc24global-main\n\nSitemap: ${SITE}/sitemap.xml\n`
  );
});
app.get('/sitemap.xml', (req, res) => {
  const today = new Date().toISOString().slice(0, 10);
  res.type('application/xml').send(
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n` +
    `  <url><loc>${SITE}/about</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority>` +
    `<xhtml:link rel="alternate" hreflang="vi" href="${SITE}/about"/>` +
    `<xhtml:link rel="alternate" hreflang="en" href="${SITE}/about?lang=en"/>` +
    `<xhtml:link rel="alternate" hreflang="ko" href="${SITE}/about?lang=ko"/></url>\n` +
    `  <url><loc>${SITE}/about?lang=en</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/about?lang=ko</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority>` +
    `<xhtml:link rel="alternate" hreflang="en" href="${SITE}/"/>` +
    `<xhtml:link rel="alternate" hreflang="vi" href="${SITE}/?lang=vi"/>` +
    `<xhtml:link rel="alternate" hreflang="ko" href="${SITE}/?lang=ko"/>` +
    `<xhtml:link rel="alternate" hreflang="x-default" href="${SITE}/"/></url>\n` +
    `  <url><loc>${SITE}/?lang=vi</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.9</priority></url>\n` +
    `  <url><loc>${SITE}/?lang=ko</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.9</priority></url>\n` +
    `  <url><loc>${SITE}/demo</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.7</priority></url>\n` +
    `  <url><loc>${SITE}/tracking</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.9</priority></url>\n` +
    `  <url><loc>${SITE}/tracking-info</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.9</priority>` +
    `<xhtml:link rel="alternate" hreflang="vi" href="${SITE}/tracking-info"/>` +
    `<xhtml:link rel="alternate" hreflang="en" href="${SITE}/tracking-info?lang=en"/>` +
    `<xhtml:link rel="alternate" hreflang="ko" href="${SITE}/tracking-info?lang=ko"/></url>\n` +
    `  <url><loc>${SITE}/tracking-info?lang=en</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/tracking-info?lang=ko</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/customs-guide</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.7</priority></url>\n` +
    `  <url><loc>${SITE}/tools</loc><lastmod>${today}</lastmod><changefreq>daily</changefreq><priority>0.7</priority></url>\n` +
    `  <url><loc>${SITE}/pccc</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/food-korea</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/import-guide</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.7</priority></url>\n` +
    `  <url><loc>${SITE}/size-korea</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.7</priority></url>\n` +
    `  <url><loc>${SITE}/travel-korea</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/shopping-korea</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/ten-tieng-han</loc><lastmod>${today}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>\n` +
    `  <url><loc>${SITE}/nguoi-viet-o-han</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.9</priority></url>\n` +
    `</urlset>\n`
  );
});

// ── SEO trang chủ theo ngôn ngữ (đa ngữ index được trên Google/Naver) ────────
const HOME_SEO = {
  en: {
    title: 'Logistics Software & Accounting for Korea–Global Operations | TransFlash Logistics',
    desc:  'Logistics software for businesses: bulk Korean postal code lookup, customs clearance tracking (UNI-PASS), address normalization, Excel waybill automation and logistics accounting. EN · KO · VI.',
    kw:    'logistics software, logistics accounting software, logistics management software, software for logistics company, bulk korean postal code lookup, korea postal code api, korea customs tracking, UNI-PASS, address normalization, waybill automation',
    locale: 'en_US', canon: '',
  },
  vi: {
    title: 'Phần mềm logistics & kế toán cho công ty logistics Hàn – Việt | TransFlash Logistics',
    desc:  'Phần mềm logistics cho doanh nghiệp: tra mã bưu điện Hàn Quốc hàng loạt, tra cứu thông quan (UNI-PASS), chuẩn hóa địa chỉ, xử lý Excel vận đơn và kế toán công ty logistics. Việt · Anh · Hàn.',
    kw:    'phần mềm logistics, phần mềm quản lý logistics, phần mềm kế toán logistics, phần mềm kế toán công ty logistics, tra mã bưu điện hàn quốc hàng loạt, tra cứu thông quan hàn quốc, UNI-PASS, phần mềm vận đơn, chuẩn hóa địa chỉ hàn quốc',
    locale: 'vi_VN', canon: '?lang=vi',
  },
  ko: {
    title: '물류 소프트웨어 & 물류 회계 (한국-글로벌) | TransFlash Logistics',
    desc:  '물류 기업을 위한 소프트웨어: 한국 우편번호 일괄 조회, 통관 조회(UNI-PASS), 주소 정규화, 엑셀 운송장 자동화, 물류 회계. 한국어·영어·베트남어 지원.',
    kw:    '물류 소프트웨어, 물류 회계 소프트웨어, 물류 관리 소프트웨어, 한국 우편번호 일괄 조회, 우편번호 조회 API, 통관 조회, UNI-PASS, 주소 정규화, 운송장 자동화',
    locale: 'ko_KR', canon: '?lang=ko',
  },
};
// ── Trang chính — PUBLIC: ai cũng vào được (khách hoặc đã login) ─────────────
app.get('/', (req, res) => {
  const lang = ['vi', 'en', 'ko'].includes(req.query.lang) ? req.query.lang : 'en';
  const s = HOME_SEO[lang];
  sendTpl(res, 'app.html', {
    __LANG__: lang, __TITLE__: s.title, __DESC__: s.desc,
    __KEYWORDS__: s.kw, __LOCALE__: s.locale, __CANON__: s.canon,
  });
});

// ── Trang DEMO — PUBLIC: gộp 2 tool (mã bưu điện + thông quan) qua iframe embed
app.get('/demo', (req, res) => {
  sendTpl(res, 'demo.html');
});

// ── Trang xử lý file vận đơn — chỉ gói Pro / Enterprise ──────────────────────
app.get('/shipping', requireAuth, (req, res) => {
  if (!canShipping(userFromReq(req))) return res.redirect('/');   // VC24 + SHIPPING_USERS + SHIPPING_VIEW_USERS
  sendPage(res, 'views', 'shipping.html');
});

// ── Start (bỏ qua khi Vercel import) ─────────────────────────────────────────
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
    console.log(`Users: ${Object.keys(USERS).join(', ')}`);
  });
}

module.exports = app;
