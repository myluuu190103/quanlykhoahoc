import htmlContent from './index.html';
const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
  'access-control-allow-headers': 'content-type,authorization'
};
const DEFAULT_LOGO = '';
const DEFAULT_COMMITMENT = '';

const SECURITY_VERSION = 'v12-security-production';
const SESSION_TTL_SECONDS = 60 * 60 * 12; // 12 giờ
const LOGIN_LOCK_WINDOW_SECONDS = 60 * 15; // 15 phút
const LOGIN_MAX_FAILS = 5;
let SECURITY_TABLES_READY = false;
const PROTECTED_ROUTES = [
  ['/api/courses', ['GET','POST']],
  ['/api/settings', ['POST']],
  ['/api/google-sheet/info', ['GET']],
  ['/api/google-sheet/test', ['POST']],
  ['/api/course-accounts', ['GET']],
  ['/api/course-accounts/import', ['POST']],
  ['/api/auditor-links', ['GET','POST']],
  ['/api/auditor-links/delete', ['POST']],
  ['/api/students', ['POST']],
  ['/api/students/import', ['POST']],
  ['/api/students/delete', ['POST']],
  ['/api/attendance/import-zoom', ['POST']],
  ['/api/homework-questions', ['POST']],
  ['/api/report', ['GET']],
  ['/api/sync-supabase-page', ['POST']],
  ['/api/reconcile-supabase', ['POST']],
  ['/api/reconcile-supabase-page', ['POST']],
  ['/api/sync-supabase', ['POST']]
];
const DEFAULT_HOMEWORK_QUESTIONS = [
  { field_key: 'wakeup_answer', input_type: 'textarea', required: 'true', sort_order: 2, label: '2. Sáng nay bạn có dậy đúng giờ chứ? Bạn dậy lúc mấy giờ?', placeholder: 'Ví dụ: Có, mình dậy lúc 4h55...' },
  { field_key: 'movement_answer', input_type: 'textarea', required: 'true', sort_order: 3, label: '3. Hôm nay bạn đã vận động bao nhiêu phút? Bộ môn gì?', placeholder: 'Ví dụ: 30 phút đi bộ / yoga / gym / khí công...' },
  { field_key: 'silence_answer', input_type: 'textarea', required: 'true', sort_order: 4, label: '4. Hôm nay bạn đã ngồi tĩnh lặng được bao lâu? Bạn cảm thấy thế nào?', placeholder: 'Ví dụ: 15 phút, cảm thấy nhẹ hơn và rõ tâm hơn...' },
  { field_key: 'event_answer', input_type: 'textarea', required: 'true', sort_order: 5, label: '5. Một sự kiện nổi bật trong ngày, phản ứng tâm của bạn và kết quả diễn biến ra sao?', placeholder: '- Sự kiện: ...\n- Phản ứng tâm: ...\n- Kết quả: ...' },
  { field_key: 'zoom_lesson_answer', input_type: 'textarea', required: 'false', sort_order: 6, label: '6. Nếu hôm nay có Zoom chia sẻ, bài học tâm đắc nhất của bạn là gì?', placeholder: 'Nếu không có Zoom, có thể ghi: Hôm nay không có Zoom' },
  { field_key: 'gratitude_answer', input_type: 'textarea', required: 'true', sort_order: 7, label: '7. Ngay lúc này đây, từ sâu thẳm trong trái tim, bạn cảm thấy biết ơn vì điều gì?', placeholder: '1. Mình biết ơn vì...\n2. Mình biết ơn vì...' },
  { field_key: 'score_answer', input_type: 'score', required: 'true', sort_order: 8, label: '8. Theo thang điểm 10, hôm nay bạn tự chấm mình mấy điểm?', placeholder: 'Chọn điểm tự chấm' },
  { field_key: 'tomorrow_tasks_answer', input_type: 'textarea', required: 'true', sort_order: 9, label: '9. 3 việc quan trọng nhất bạn cần làm vào ngày mai là gì?', placeholder: '1. ...\n2. ...\n3. ...' }
];
const ENTITIES = {
  settings: {
    sourceTable: (prefix) => `${prefix}_settings`,
    label: 'Cài đặt'
  },
  students: {
    sourceTable: (prefix) => `${prefix}_students`,
    label: 'Học viên'
  },
  attendance: {
    sourceTable: (prefix) => `${prefix}_attendance_history`,
    label: 'Điểm danh'
  },
  homework: {
    sourceTable: (prefix) => `${prefix}_homework_answers`,
    label: 'Bài tập'
  }
};
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { headers: CORS_HEADERS });
    try {
      if (url.pathname === '/api/health') return json({ ok: true, message: 'ChihienBeli multi-course worker running' });
      if (url.pathname.startsWith('/api/') && !env.DB) {
        return json({
          ok: false,
          error: 'Chưa bind D1 DB. Kiểm tra wrangler.toml phải có [[d1_databases]] binding = "DB" và đã điền database_id.'
        }, 500);
      }
      if (url.pathname.startsWith('/api/')) {
        await ensureSecurityTables(env);
        const rate = await checkRateLimit(env, request, url.pathname);
        if (!rate.ok) return json({ ok: false, error: rate.error, retry_after_seconds: rate.retry_after_seconds || 60 }, 429);
        if (isProtectedRoute(url.pathname, request.method)) {
          const auth = await requireSession(request, env);
          if (!auth.ok) return json({ ok: false, error: auth.error || 'Bạn cần đăng nhập lại để tiếp tục' }, auth.status || 401);
          request.auth = auth.session;
        }
      }
      if (url.pathname === '/api/bootstrap' && request.method === 'GET') return handleBootstrap(env, url, request);
      if (url.pathname === '/api/login' && request.method === 'POST') return handleLogin(request, env);
      if (url.pathname === '/api/courses' && request.method === 'GET') return handleListCourses(env);
      if (url.pathname === '/api/courses' && request.method === 'POST') return handleSaveCourse(request, env);
      if (url.pathname === '/api/settings' && request.method === 'POST') return handleSaveSettings(request, env);
      if (url.pathname === '/api/google-sheet/info' && request.method === 'GET') return handleGoogleSheetInfo(env);
      if (url.pathname === '/api/google-sheet/test' && request.method === 'POST') return handleGoogleSheetTest(request, env, ctx);
      if (url.pathname === '/api/course-login' && request.method === 'POST') return handleCourseLogin(request, env);
      if (url.pathname === '/api/course-accounts' && request.method === 'GET') return handleListCourseAccounts(env, url);
      if (url.pathname === '/api/course-accounts/import' && request.method === 'POST') return handleImportCourseAccounts(request, env);
      if (url.pathname === '/api/auditor-links' && request.method === 'GET') return handleListAuditorLinks(env, url);
      if (url.pathname === '/api/auditor-links' && request.method === 'POST') return handleSaveAuditorLink(request, env);
      if (url.pathname === '/api/auditor-links/delete' && request.method === 'POST') return handleDeleteAuditorLink(request, env);
      if (url.pathname === '/api/auditor-link' && request.method === 'GET') return handlePublicAuditorLink(env, url);
      if (url.pathname === '/api/auditor-register' && request.method === 'POST') return handleAuditorRegister(request, env);
      if (url.pathname === '/api/auditor-homework-touch' && request.method === 'POST') return handleAuditorHomeworkTouch(request, env);
      if (url.pathname === '/api/students' && request.method === 'POST') return handleSaveStudent(request, env);
      if (url.pathname === '/api/students/import' && request.method === 'POST') return handleImportStudents(request, env);
      if (url.pathname === '/api/students/delete' && request.method === 'POST') return handleDeleteStudent(request, env);
      if (url.pathname === '/api/attendance' && request.method === 'POST') return handleAttendance(request, env, ctx);
      if (url.pathname === '/api/attendance/import-zoom' && request.method === 'POST') return handleImportZoomAttendance(request, env);
      if (url.pathname === '/api/homework' && request.method === 'POST') return handleHomework(request, env, ctx);
      if (url.pathname === '/api/homework-questions' && request.method === 'POST') return handleSaveHomeworkQuestions(request, env);
      if (url.pathname === '/api/report' && request.method === 'GET') return handleReport(env, url);
      if (url.pathname === '/api/sync-supabase-page' && request.method === 'POST') return handleSyncSupabasePage(request, env);
      if (url.pathname === '/api/reconcile-supabase' && request.method === 'POST') return handleReconcileSupabase(request, env);
      if (url.pathname === '/api/reconcile-supabase-page' && request.method === 'POST') return handleReconcileSupabasePage(request, env);
      if (url.pathname === '/api/sync-supabase' && request.method === 'POST') {
        return json({
          ok: false,
          error: 'Route này đã khóa để tránh lỗi Worker 1101. Hãy dùng /api/sync-supabase-page theo từng bảng, từng trang.',
          use: '/api/sync-supabase-page'
        }, 400);
      }
      return new Response(htmlContent, {
        headers: {
          'content-type': 'text/html;charset=UTF-8',
          'cache-control': 'no-store'
        }
      });
    } catch (error) {
      return json({ ok: false, error: error.message || String(error) }, 500);
    }
  }
};
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, 'content-type': 'application/json;charset=UTF-8' }
  });
}
async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}

function getClientIp(request) {
  return request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown';
}
function getUserAgent(request) {
  return String(request.headers.get('user-agent') || '').slice(0, 240);
}
function isProtectedRoute(path, method) {
  const m = String(method || 'GET').toUpperCase();
  return PROTECTED_ROUTES.some(([prefix, methods]) => path === prefix || (path.startsWith(prefix + '/') && methods.includes(m)) || (path === prefix && methods.includes(m)));
}
async function ensureSecurityTables(env) {
  if (SECURITY_TABLES_READY) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '',
    course_id TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_sessions_expires ON chihienbeli_sessions(expires_at)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_rate_limits (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    reset_at INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at_unix INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_login_failures_user_ip ON chihienbeli_login_failures(username, ip, created_at_unix)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_username TEXT NOT NULL DEFAULT '',
    actor_role TEXT NOT NULL DEFAULT '',
    actor_scope TEXT NOT NULL DEFAULT '',
    course_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    entity TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_audit_logs_course ON chihienbeli_audit_logs(course_id, created_at)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_course_domains (
    id TEXT PRIMARY KEY,
    course_id TEXT NOT NULL,
    domain TEXT NOT NULL UNIQUE,
    dns_name TEXT NOT NULL DEFAULT '',
    dns_target TEXT NOT NULL DEFAULT '',
    is_auto TEXT NOT NULL DEFAULT 'true',
    is_active TEXT NOT NULL DEFAULT 'true',
    created_at TEXT DEFAULT (datetime('now', '+7 hours')),
    updated_at TEXT DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_course_domains_course ON chihienbeli_course_domains(course_id)`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_course_domains_domain ON chihienbeli_course_domains(domain)`).run();

  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_systems (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_system_domains (
    id TEXT PRIMARY KEY,
    system_id TEXT NOT NULL,
    domain TEXT NOT NULL UNIQUE,
    dns_name TEXT NOT NULL DEFAULT '',
    dns_target TEXT NOT NULL DEFAULT '',
    is_auto TEXT NOT NULL DEFAULT 'true',
    is_active TEXT NOT NULL DEFAULT 'true',
    created_at TEXT DEFAULT (datetime('now', '+7 hours')),
    updated_at TEXT DEFAULT (datetime('now', '+7 hours'))
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_system_domains_system ON chihienbeli_system_domains(system_id)`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_system_domains_domain ON chihienbeli_system_domains(domain)`).run();
  try { await env.DB.prepare("ALTER TABLE chihienbeli_courses ADD COLUMN system_id TEXT NOT NULL DEFAULT 'main'").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE chihienbeli_courses ADD COLUMN course_code TEXT NOT NULL DEFAULT ''").run(); } catch (_) {}
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_courses_system ON chihienbeli_courses(system_id)`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_courses_system_code ON chihienbeli_courses(system_id, course_code)`).run();
  await env.DB.prepare(`INSERT OR IGNORE INTO chihienbeli_systems (id, name, description, status) VALUES ('main', 'Hệ thống chính', 'Hệ thống mặc định', 'active')`).run();

  try { await env.DB.prepare("ALTER TABLE chihienbeli_course_accounts ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''").run(); } catch (_) {}
  try { await env.DB.prepare("ALTER TABLE chihienbeli_admins ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''").run(); } catch (_) {}
  SECURITY_TABLES_READY = true;
}
async function checkRateLimit(env, request, path) {
  const ip = getClientIp(request);
  const now = Math.floor(Date.now() / 1000);
  const minute = Math.floor(now / 60);
  let limit = 240;
  let windowSeconds = 60;
  if (path.includes('/login')) { limit = 20; windowSeconds = 60 * 10; }
  else if (path.includes('/attendance') || path.includes('/homework') || path.includes('/auditor')) limit = 120;
  else if (path.includes('/sync') || path.includes('/google-sheet')) limit = 30;
  const bucket = windowSeconds === 60 ? minute : Math.floor(now / windowSeconds);
  const key = `${ip}:${path}:${bucket}`.slice(0, 240);
  const resetAt = (bucket + 1) * windowSeconds;
  await env.DB.prepare(`INSERT INTO chihienbeli_rate_limits (key, count, reset_at, updated_at)
    VALUES (?, 1, ?, ?)
    ON CONFLICT(key) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at`).bind(key, resetAt, nowVN()).run();
  const row = await env.DB.prepare('SELECT count, reset_at FROM chihienbeli_rate_limits WHERE key = ?').bind(key).first();
  if (row && Number(row.count) > limit) return { ok: false, error: 'Hệ thống đang nhận quá nhiều request. Vui lòng thử lại sau ít phút.', retry_after_seconds: Math.max(1, Number(row.reset_at || resetAt) - now) };
  return { ok: true };
}
async function checkLoginLock(env, username, ip) {
  const since = Math.floor(Date.now() / 1000) - LOGIN_LOCK_WINDOW_SECONDS;
  const row = await env.DB.prepare(`SELECT COUNT(*) AS total FROM chihienbeli_login_failures WHERE username = ? AND ip = ? AND created_at_unix >= ?`).bind(username, ip, since).first();
  const total = Number(row?.total || 0);
  return { locked: total >= LOGIN_MAX_FAILS, minutes: Math.ceil(LOGIN_LOCK_WINDOW_SECONDS / 60) };
}
async function recordLoginFailure(env, username, ip, reason) {
  await env.DB.prepare(`INSERT INTO chihienbeli_login_failures (username, ip, reason, created_at_unix) VALUES (?, ?, ?, ?)`).bind(username, ip, reason, Math.floor(Date.now()/1000)).run();
}
async function clearLoginFailures(env, username, ip) {
  try { await env.DB.prepare(`DELETE FROM chihienbeli_login_failures WHERE username = ? AND ip = ?`).bind(username, ip).run(); } catch (_) {}
}
async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hashPassword(env, password) {
  const pepper = env.PASSWORD_PEPPER || env.SUPER_ADMIN_PASSWORD || 'chihienbeli-pepper';
  return await sha256Hex(`${pepper}:${password}`);
}
async function verifyPassword(env, password, row) {
  if (!row) return false;
  if (row.password_hash) return safeEqual(await hashPassword(env, password), row.password_hash);
  return safeEqual(password, row.password || ''); // tương thích dữ liệu cũ; khi lưu mới sẽ dùng hash
}
function safeEqual(a, b) {
  a = String(a || ''); b = String(b || '');
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}
function bearerToken(request) {
  const h = String(request.headers.get('authorization') || '');
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : '';
}
async function createSession(env, loginData, request) {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const token = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  const expiresAt = Math.floor(Date.now()/1000) + SESSION_TTL_SECONDS;
  await env.DB.prepare(`INSERT INTO chihienbeli_sessions (token, username, role, scope, course_id, expires_at, ip, user_agent)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(token, loginData.username || '', loginData.role || '', loginData.scope || '', loginData.course_id || '', expiresAt, getClientIp(request), getUserAgent(request)).run();
  return token;
}
async function requireSession(request, env) {
  const token = bearerToken(request);
  if (!token) return { ok: false, status: 401, error: 'Thiếu phiên đăng nhập. Vui lòng đăng nhập lại.' };
  const now = Math.floor(Date.now()/1000);
  const session = await env.DB.prepare(`SELECT * FROM chihienbeli_sessions WHERE token = ? AND expires_at > ? LIMIT 1`).bind(token, now).first();
  if (!session) return { ok: false, status: 401, error: 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.' };
  return { ok: true, session };
}
async function writeAudit(env, request, actor, action, entity = '', courseId = '', details = {}) {
  try {
    await env.DB.prepare(`INSERT INTO chihienbeli_audit_logs (actor_username, actor_role, actor_scope, course_id, action, entity, ip, user_agent, details_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(actor?.username || '', actor?.role || '', actor?.scope || '', courseId || actor?.course_id || '', action, entity, getClientIp(request), getUserAgent(request), JSON.stringify(details || {}).slice(0, 5000)).run();
  } catch (_) {}
}
function normalizeCourse(raw) {
  const value = String(raw || 'default').trim().toLowerCase();
  return slugify(value || 'default');
}
function makeCourseKey(systemId, courseCode) {
  const sys = normalizeCourse(systemId || 'main');
  const code = normalizeCourse(courseCode || 'default');
  return `${sys}__${code}`;
}
function courseCodeOf(course) {
  return normalizeCourse(course?.course_code || course?.public_course_code || course?.slug || course?.id || 'default');
}
function slugify(value) {
  return String(value || '')
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd').replace(/Đ/g, 'D')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'default';
}
function nowVN() {
  return new Date(Date.now() + 7 * 60 * 60 * 1000).toISOString().replace('T', ' ').slice(0, 19);
}
function truthy(value) {
  return value === true || value === 1 || value === '1' || String(value).toLowerCase() === 'true';
}
async function ensureHomeworkDynamicColumns(env) {
  const { results: answerCols } = await env.DB.prepare('PRAGMA table_info(chihienbeli_homework_answers)').all();
  const answerNames = new Set((answerCols || []).map(c => c.name));
  if (!answerNames.has('answers_json')) {
    try { await env.DB.prepare("ALTER TABLE chihienbeli_homework_answers ADD COLUMN answers_json TEXT DEFAULT ''").run(); } catch (_) {}
  }
  const { results: questionCols } = await env.DB.prepare('PRAGMA table_info(chihienbeli_homework_questions)').all();
  const questionNames = new Set((questionCols || []).map(c => c.name));
  if (!questionNames.has('is_active')) {
    try { await env.DB.prepare("ALTER TABLE chihienbeli_homework_questions ADD COLUMN is_active TEXT NOT NULL DEFAULT 'true'").run(); } catch (_) {}
  }
}
async function ensureAuditorTables(env) {
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_auditor_links (
      token TEXT PRIMARY KEY,
      course_id TEXT NOT NULL,
      title TEXT NOT NULL DEFAULT 'Link dự thính',
      prefix TEXT NOT NULL DEFAULT 'DT-',
      phone_digits INTEGER NOT NULL DEFAULT 4,
      enable_zoom TEXT NOT NULL DEFAULT 'true',
      enable_homework TEXT NOT NULL DEFAULT 'false',
      extra_fields_json TEXT NOT NULL DEFAULT '',
      support_rules_json TEXT NOT NULL DEFAULT '',
      is_active TEXT NOT NULL DEFAULT 'true',
      created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
    )`).run();
    await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_auditor_links_course ON chihienbeli_auditor_links(course_id)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS chihienbeli_auditor_submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL,
      course_id TEXT NOT NULL,
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      generated_student_id TEXT NOT NULL,
      extra_data_json TEXT NOT NULL DEFAULT '',
      support_name TEXT NOT NULL DEFAULT '',
      support_phone TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours')),
      last_zoom_at TEXT NOT NULL DEFAULT '',
      last_homework_at TEXT NOT NULL DEFAULT '',
      UNIQUE(token, phone)
    )`).run();
    await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_auditor_submissions_course ON chihienbeli_auditor_submissions(course_id)`).run();
    await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_chihienbeli_auditor_submissions_token ON chihienbeli_auditor_submissions(token)`).run();
    try {
      const { results: linkCols } = await env.DB.prepare('PRAGMA table_info(chihienbeli_auditor_links)').all();
      const names = new Set((linkCols || []).map(c => c.name));
      if (!names.has('extra_fields_json')) await env.DB.prepare("ALTER TABLE chihienbeli_auditor_links ADD COLUMN extra_fields_json TEXT NOT NULL DEFAULT ''").run();
      if (!names.has('support_rules_json')) await env.DB.prepare("ALTER TABLE chihienbeli_auditor_links ADD COLUMN support_rules_json TEXT NOT NULL DEFAULT ''").run();
    } catch (_) {}
    try {
      const { results: subCols } = await env.DB.prepare('PRAGMA table_info(chihienbeli_auditor_submissions)').all();
      const names = new Set((subCols || []).map(c => c.name));
      if (!names.has('extra_data_json')) await env.DB.prepare("ALTER TABLE chihienbeli_auditor_submissions ADD COLUMN extra_data_json TEXT NOT NULL DEFAULT ''").run();
      if (!names.has('support_name')) await env.DB.prepare("ALTER TABLE chihienbeli_auditor_submissions ADD COLUMN support_name TEXT NOT NULL DEFAULT ''").run();
      if (!names.has('support_phone')) await env.DB.prepare("ALTER TABLE chihienbeli_auditor_submissions ADD COLUMN support_phone TEXT NOT NULL DEFAULT ''").run();
    } catch (_) {}
  } catch (error) {
    console.log('ensureAuditorTables failed:', error.message || error);
  }
}
function makeToken(prefix = 'dt') {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = String(prefix || 'dt').replace(/[^a-z0-9]/gi, '').toLowerCase().slice(0, 8) || 'dt';
  out += '-';
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  for (const b of bytes) out += alphabet[b % alphabet.length];
  return out;
}
function cleanPhone(phone) {
  return String(phone || '').replace(/[^0-9]/g, '');
}
function cleanZoomName(name) {
  return String(name || '')
    .trim()
    .replace(/\s+/g, ' ')
    .replace(/[;\t\r\n]+/g, ' ')
    .slice(0, 60);
}
function buildAuditorStudentId(link, name, phone) {
  const digits = Math.max(0, Math.min(12, Number(link.phone_digits || 4)));
  const phoneClean = cleanPhone(phone);
  const tail = digits ? phoneClean.slice(-digits) : '';
  const baseName = cleanZoomName(name) || 'Du thinh';
  const prefix = String(link.prefix || '').trim();
  return `${prefix}${baseName}${tail ? '-' + tail : ''}`.replace(/\s+/g, ' ').trim();
}
function safeQuestionKey(raw, fallbackIndex = 0) {
  const cleaned = String(raw || '')
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd').replace(/Đ/g, 'D')
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || `custom_${Date.now()}_${fallbackIndex}`;
}
function clampNumber(value, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return min;
  return Math.max(min, Math.min(max, Math.floor(n)));
}
function supabaseHeaders(anonKey, withCount = false) {
  const h = {
    apikey: anonKey,
    authorization: `Bearer ${anonKey}`,
    'content-type': 'application/json'
  };
  if (withCount) h.prefer = 'count=exact';
  return h;
}
function parseContentRangeTotal(range, fallbackRows, offset) {
  const m = String(range || '').match(/\/(\d+)$/);
  if (m) return Number(m[1]);
  return offset + fallbackRows;
}
function chunkArray(arr, size) {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}
async function ensureCourse(env, courseId) {
  const id = String(courseId || '').trim();
  const norm = normalizeCourse(id || 'default');
  let row = await env.DB.prepare(`
    SELECT * FROM chihienbeli_courses
    WHERE id = ? OR slug = ? OR course_code = ?
    LIMIT 1
  `).bind(id || norm, norm, norm).first();
  if (row) return row;
  // Production: không tự seed logo/data default. Chỉ tạo default tối thiểu khi thật sự cần fallback.
  if (norm === 'default') {
    await env.DB.prepare(`
      INSERT OR IGNORE INTO chihienbeli_courses
        (id, system_id, course_code, slug, name, description, logo_url, commitment_image_url, require_password, entry_password, allow_course_switch, status)
      VALUES ('main__default', 'main', 'default', 'main__default', 'K1 - Chuyển hoá thân tâm', 'Khóa học mặc định', '', '', 'false', '', 'true', 'active')
    `).run();
    return await env.DB.prepare('SELECT * FROM chihienbeli_courses WHERE id = ? LIMIT 1').bind('main__default').first();
  }
  return null;
}
async function ensureDefaultSettings(env, courseId) {
  const keys = ['zoom_link', 'doc_link', 'zalo_support_phone', 'video_link', 'video_password', 'bg_pc', 'bg_mobile', 'is_locked', 'page_password', 'require_account_login', 'homework_enabled', 'google_sheet_enabled', 'google_sheet_url', 'google_attendance_sheet_name', 'google_homework_sheet_name'];
  const statements = keys.map((key) => env.DB.prepare(`
    INSERT OR IGNORE INTO chihienbeli_settings (course_id, key, value, updated_at)
    VALUES (?, ?, ?, ?)
  `).bind(courseId, key, key === 'homework_enabled' ? 'true' : ((key === 'is_locked' || key === 'require_account_login') ? 'false' : ''), nowVN()));
  await env.DB.batch(statements);
}
async function getSettingsObject(env, courseId) {
  await ensureDefaultSettings(env, courseId);
  const { results } = await env.DB.prepare('SELECT key, value FROM chihienbeli_settings WHERE course_id = ?').bind(courseId).all();
  const settings = {};
  for (const row of results || []) settings[row.key] = row.value;
  return settings;
}
async function ensureDefaultHomeworkQuestions(env, courseId) {
  await ensureHomeworkDynamicColumns(env);
  const { results: existing } = await env.DB.prepare('SELECT COUNT(*) AS total FROM chihienbeli_homework_questions WHERE course_id = ?').bind(courseId).all();
  if (Number(existing?.[0]?.total || 0) > 0) return;
  const statements = DEFAULT_HOMEWORK_QUESTIONS.map(q => env.DB.prepare(`
    INSERT OR IGNORE INTO chihienbeli_homework_questions
      (course_id, field_key, label, placeholder, input_type, required, sort_order, is_active, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'true', ?)
  `).bind(courseId, q.field_key, q.label, q.placeholder, q.input_type, q.required, q.sort_order, nowVN()));
  if (statements.length) await env.DB.batch(statements);
}
async function getHomeworkQuestions(env, courseId) {
  await ensureDefaultHomeworkQuestions(env, courseId);
  const { results } = await env.DB.prepare(`
    SELECT course_id, field_key, label, placeholder, input_type, required, sort_order, updated_at
    FROM chihienbeli_homework_questions
    WHERE course_id = ? AND COALESCE(is_active, 'true') = 'true'
    ORDER BY sort_order ASC
  `).bind(courseId).all();
  return results || [];
}
async function handleSaveHomeworkQuestions(request, env) {
  await ensureHomeworkDynamicColumns(env);
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const rows = Array.isArray(body.questions) ? body.questions : [];
  const now = nowVN();
  const statements = [env.DB.prepare(`
    UPDATE chihienbeli_homework_questions
    SET is_active = 'false', updated_at = ?
    WHERE course_id = ?
  `).bind(now, course.id)];
  rows.forEach((row, index) => {
    const key = safeQuestionKey(row.field_key, index);
    const label = String(row.label || `Câu ${index + 1}`).trim();
    const inputType = String(row.input_type || row.type || 'textarea') === 'score' ? 'score' : 'textarea';
    statements.push(env.DB.prepare(`
      INSERT INTO chihienbeli_homework_questions
        (course_id, field_key, label, placeholder, input_type, required, sort_order, is_active, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'true', ?)
      ON CONFLICT(course_id, field_key) DO UPDATE SET
        label=excluded.label,
        placeholder=excluded.placeholder,
        input_type=excluded.input_type,
        required=excluded.required,
        sort_order=excluded.sort_order,
        is_active='true',
        updated_at=excluded.updated_at
    `).bind(
      course.id,
      key,
      label,
      String(row.placeholder ?? ''),
      inputType,
      truthy(row.required) ? 'true' : 'false',
      index + 1,
      now
    ));
  });
  await env.DB.batch(statements);
  const questions = await getHomeworkQuestions(env, course.id);
  return json({ ok: true, data: { count: questions.length, questions } });
}
function normalizeHost(host='') {
  return String(host || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
}
function makeSystemDomain(systemId, env) {
  const root = normalizeHost(env.ROOT_DOMAIN || 'tamiload.com');
  const code = normalizeCourse(systemId || 'main');
  return `${code}-lms.${root}`;
}
function makeCourseDomain(courseId, env) {
  // Backward compatibility: khóa cũ chưa có system_id vẫn có thể dùng domain theo mã khóa.
  return makeSystemDomain(courseId, env);
}
function makeCoursePublicLink(courseId, domain, env) {
  const d = normalizeHost(domain || makeSystemDomain(courseId, env));
  const code = normalizeCourse(courseId);
  return `https://${d}/?course=${encodeURIComponent(code)}`;
}
function makeSystemCoursePublicLink(systemId, courseCode, domain, env) {
  const d = normalizeHost(domain || makeSystemDomain(systemId, env));
  const code = normalizeCourse(courseCode);
  return `https://${d}/?course=${encodeURIComponent(code)}`;
}
function getDnsRecordName(domain, env) {
  const root = normalizeHost(env.ROOT_DOMAIN || 'tamiload.com');
  const d = normalizeHost(domain);
  return d.endsWith('.' + root) ? d.slice(0, -(root.length + 1)) : d;
}
async function resolveCourseFromUrl(env, url, request) {
  const fromQueryRaw = url.searchParams.get('course') || url.searchParams.get('cource');
  const fromQuery = fromQueryRaw ? normalizeCourse(fromQueryRaw) : '';
  const host = normalizeHost(request.headers.get('host') || url.hostname);

  let systemId = '';
  let systemDomain = '';
  if (host) {
    try {
      const sys = await env.DB.prepare(`
        SELECT system_id, domain
        FROM chihienbeli_system_domains
        WHERE lower(domain) = ? AND is_active = 'true'
        LIMIT 1
      `).bind(host).first();
      if (sys?.system_id) {
        systemId = normalizeCourse(sys.system_id);
        systemDomain = sys.domain || host;
      }
    } catch (_) {}
  }

  // Link chính thức: subdomain hệ thống + ?course=mã-khóa.
  // Ví dụ k28-lms.tamiload.com/?course=ngay-1 -> course_id nội bộ k28__ngay-1.
  if (fromQuery && systemId) {
    const row = await env.DB.prepare(`
      SELECT id, system_id, course_code, slug
      FROM chihienbeli_courses
      WHERE system_id = ?
        AND (course_code = ? OR slug = ? OR id = ?)
      LIMIT 1
    `).bind(systemId, fromQuery, fromQuery, fromQuery).first();
    if (row?.id) return { course_id: row.id, system_id: row.system_id, course_code: row.course_code || fromQuery, source: 'system_domain_query', domain: systemDomain };
    // Nếu khóa chưa có trong DB nhưng admin đang tạo mới, vẫn không đoán sang hệ khác.
    return { course_id: makeCourseKey(systemId, fromQuery), system_id: systemId, course_code: fromQuery, source: 'system_domain_query_new', domain: systemDomain };
  }

  // Legacy/dự phòng: có ?course nhưng không có domain hệ thống.
  if (fromQuery) return { course_id: fromQuery, course_code: fromQuery, source: 'query' };

  if (!host) return { course_id: '', source: 'none' };
  try {
    const row = await env.DB.prepare(`
      SELECT course_id, domain
      FROM chihienbeli_course_domains
      WHERE lower(domain) = ? AND is_active = 'true'
      LIMIT 1
    `).bind(host).first();
    if (row?.course_id) return { course_id: row.course_id, source: 'course_domain', domain: row.domain };
  } catch (_) {}

  if (systemId) return { course_id: '', system_id: systemId, source: 'system_domain', domain: systemDomain };
  return { course_id: '', source: 'none', domain: host };
}
async function upsertCourseDomain(env, courseId, domain, isAuto='true') {
  const d = normalizeHost(domain);
  if (!d) return null;
  const dnsName = getDnsRecordName(d, env);
  const target = normalizeHost(env.WORKER_TARGET_HOST || '');
  await env.DB.prepare(`
    INSERT INTO chihienbeli_course_domains (id, course_id, domain, dns_name, dns_target, is_auto, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, 'true', ?, ?)
    ON CONFLICT(domain) DO UPDATE SET
      course_id=excluded.course_id,
      dns_name=excluded.dns_name,
      dns_target=excluded.dns_target,
      is_auto=excluded.is_auto,
      is_active='true',
      updated_at=excluded.updated_at
  `).bind(`${courseId}:${d}`, courseId, d, dnsName, target, isAuto, nowVN(), nowVN()).run();
  return { domain: d, dns_name: dnsName, target };
}
async function upsertSystemDomain(env, systemId, domain, isAuto='true') {
  const sid = normalizeCourse(systemId || 'main');
  const d = normalizeHost(domain || makeSystemDomain(sid, env));
  if (!d) return null;
  const dnsName = getDnsRecordName(d, env);
  const target = normalizeHost(env.WORKER_TARGET_HOST || '');
  await env.DB.prepare(`
    INSERT INTO chihienbeli_systems (id, name, description, status, created_at, updated_at)
    VALUES (?, ?, '', 'active', ?, ?)
    ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at
  `).bind(sid, sid.toUpperCase(), nowVN(), nowVN()).run();
  await env.DB.prepare(`
    INSERT INTO chihienbeli_system_domains (id, system_id, domain, dns_name, dns_target, is_auto, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, 'true', ?, ?)
    ON CONFLICT(domain) DO UPDATE SET
      system_id=excluded.system_id,
      dns_name=excluded.dns_name,
      dns_target=excluded.dns_target,
      is_auto=excluded.is_auto,
      is_active='true',
      updated_at=excluded.updated_at
  `).bind(`${sid}:${d}`, sid, d, dnsName, target, isAuto, nowVN(), nowVN()).run();
  return { system_id: sid, domain: d, dns_name: dnsName, target };
}
async function createCloudflareCname(env, domain) {
  const token = env.CLOUDFLARE_API_TOKEN;
  const zoneId = env.CLOUDFLARE_ZONE_ID;
  const target = normalizeHost(env.WORKER_TARGET_HOST || '');
  if (!token || !zoneId || !target) return { ok: false, skipped: true, message: 'Thiếu CLOUDFLARE_API_TOKEN / CLOUDFLARE_ZONE_ID / WORKER_TARGET_HOST' };
  const name = getDnsRecordName(domain, env);
  const api = `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`;
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  try {
    const q = await fetch(`${api}?type=CNAME&name=${encodeURIComponent(domain)}`, { headers });
    const found = await q.json().catch(()=>({}));
    const existing = Array.isArray(found.result) && found.result[0];
    const payload = { type: 'CNAME', name, content: target, ttl: 1, proxied: true, comment: 'Auto course domain by ChihienBeli LMS' };
    const res = await fetch(existing ? `${api}/${existing.id}` : api, { method: existing ? 'PUT' : 'POST', headers, body: JSON.stringify(payload) });
    const data = await res.json().catch(()=>({}));
    if (!res.ok || data.success === false) return { ok: false, error: data.errors?.[0]?.message || 'Cloudflare DNS API lỗi' };
    return { ok: true, id: data.result?.id || existing?.id || '', name, target };
  } catch (e) {
    return { ok: false, error: e.message || String(e) };
  }
}
async function createCloudflareWorkerRoute(env, domain) {
  const token = env.CLOUDFLARE_API_TOKEN;
  const zoneId = env.CLOUDFLARE_ZONE_ID;
  const script = env.WORKER_SCRIPT_NAME || env.CLOUDFLARE_WORKER_SCRIPT_NAME || '';
  if (!token || !zoneId || !script) return { ok: false, skipped: true, message: 'Thiếu WORKER_SCRIPT_NAME nên bỏ qua tạo Worker route. Nếu đã có wildcard route *.tamiload.com/* thì không sao.' };
  const pattern = `${normalizeHost(domain)}/*`;
  const api = `https://api.cloudflare.com/client/v4/zones/${zoneId}/workers/routes`;
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  try {
    const list = await fetch(api, { headers });
    const listData = await list.json().catch(()=>({}));
    const existing = Array.isArray(listData.result) ? listData.result.find(r => String(r.pattern || '').toLowerCase() === pattern.toLowerCase()) : null;
    const payload = { pattern, script };
    const res = await fetch(existing ? `${api}/${existing.id}` : api, { method: existing ? 'PUT' : 'POST', headers, body: JSON.stringify(payload) });
    const data = await res.json().catch(()=>({}));
    if (!res.ok || data.success === false) return { ok: false, error: data.errors?.[0]?.message || 'Cloudflare Worker route API lỗi' };
    return { ok: true, id: data.result?.id || existing?.id || '', pattern, script };
  } catch (e) {
    return { ok: false, error: e.message || String(e) };
  }
}
async function handleBootstrap(env, url, request) {
  const resolved = await resolveCourseFromUrl(env, url, request);
  const courseId = resolved.course_id;
  if (!courseId) return json({ ok: false, code: 'NO_COURSE_DOMAIN_MAPPING', error: 'Domain này chưa được map vào khóa học. Không có ?course= nên hiển thị cổng quản trị.' }, 404);
  let course = await ensureCourse(env, courseId);
  if (!course) {
    return json({ ok: false, error: 'Khóa học không tồn tại hoặc đã bị khóa', course_id: courseId }, 404);
  }
  if (course.status !== 'active') return json({ ok: false, error: 'Khóa học đang bị khóa', course_id: courseId }, 403);
  const settings = await getSettingsObject(env, course.id);
  const { results: students } = await env.DB.prepare(`
    SELECT id, name, group_name, created_at, updated_at
    FROM chihienbeli_students
    WHERE course_id = ?
    ORDER BY created_at DESC
  `).bind(course.id).all();
  const { results: history } = await env.DB.prepare(`
    SELECT id, student_id, date_str, time_str, is_valid, created_at
    FROM chihienbeli_attendance_history
    WHERE course_id = ?
    ORDER BY id DESC
  `).bind(course.id).all();
  const { results: homework } = await env.DB.prepare(`
    SELECT * FROM chihienbeli_homework_answers
    WHERE course_id = ?
    ORDER BY id DESC
  `).bind(course.id).all();
  const homeworkQuestions = await getHomeworkQuestions(env, course.id);
  course.course_code = course.course_code || course.slug || course.id;
  return json({ ok: true, data: { course, settings, students: students || [], history: history || [], homework: homework || [], homework_questions: homeworkQuestions } });
}
async function handleLogin(request, env) {
  const body = await readJson(request);
  const username = String(body.username || '').trim();
  const password = String(body.password || '').trim();
  const courseId = body.course_id || body.course ? normalizeCourse(body.course_id || body.course) : '';
  const ip = getClientIp(request);
  if (!username || !password) {
    return json({ ok: false, error: 'Vui lòng nhập tài khoản và mật khẩu' }, 400);
  }
  const locked = await checkLoginLock(env, username, ip);
  if (locked.locked) {
    return json({ ok: false, error: `Tài khoản/IP đăng nhập sai quá nhiều. Vui lòng thử lại sau ${locked.minutes} phút.` }, 429);
  }

  let loginData = null;
  // Tài khoản tổng hệ thống lấy từ Cloudflare Secret, không ghi sẵn trong code production.
  if (env.SUPER_ADMIN_USERNAME && env.SUPER_ADMIN_PASSWORD) {
    if (safeEqual(username, env.SUPER_ADMIN_USERNAME) && safeEqual(password, env.SUPER_ADMIN_PASSWORD)) {
      loginData = { username, role: 'super_admin', scope: 'system', course_id: '' };
    }
  }
  if (!loginData) {
    try {
      const admin = await env.DB.prepare('SELECT username, role, password, password_hash FROM chihienbeli_admins WHERE username = ? LIMIT 1')
        .bind(username).first();
      if (admin && await verifyPassword(env, password, admin)) loginData = { username: admin.username, role: admin.role || 'super_admin', scope: 'system', course_id: '' };
    } catch (error) {
      return json({
        ok: false,
        error: 'Chưa khởi tạo bảng quản trị. Hãy chạy schema.sql trên D1 rồi deploy lại.',
        detail: error.message || String(error)
      }, 500);
    }
  }
  // Tài khoản quản lý riêng theo khóa hiện tại. Chỉ hoạt động khi đang ở link ?course=...
  if (!loginData && courseId) {
    try {
      const account = await env.DB.prepare(`
        SELECT course_id, username, display_name, role, is_active, password, password_hash
        FROM chihienbeli_course_accounts
        WHERE course_id = ? AND username = ? AND is_active = 'true'
        LIMIT 1
      `).bind(courseId, username).first();
      if (account && await verifyPassword(env, password, account)) {
        loginData = { course_id: account.course_id, username: account.username, display_name: account.display_name, scope: 'course', role: account.role || 'course_admin' };
      }
    } catch (error) {
      return json({
        ok: false,
        error: 'Chưa khởi tạo bảng tài khoản khóa học. Hãy chạy schema.sql trên D1 rồi deploy lại.',
        detail: error.message || String(error)
      }, 500);
    }
  }
  if (!loginData) {
    await recordLoginFailure(env, username, ip, 'bad_credentials');
    if (!env.SUPER_ADMIN_USERNAME || !env.SUPER_ADMIN_PASSWORD) {
      return json({ ok: false, error: 'Chưa cấu hình SUPER_ADMIN_USERNAME / SUPER_ADMIN_PASSWORD trong Cloudflare Secrets.' }, 401);
    }
    return json({ ok: false, error: 'Sai tài khoản hoặc mật khẩu' }, 401);
  }
  await clearLoginFailures(env, username, ip);
  const token = await createSession(env, loginData, request);
  await writeAudit(env, request, loginData, 'login_success', 'auth', loginData.course_id || '', { scope: loginData.scope, role: loginData.role });
  return json({ ok: true, data: { ...loginData, token, expires_in: SESSION_TTL_SECONDS } });
}
async function handleListCourses(env) {
  const { results } = await env.DB.prepare(`
    SELECT c.*,
      COALESCE(c.system_id, 'main') AS system_id,
      COALESCE(NULLIF(c.course_code, ''), c.slug, c.id) AS course_code,
      COALESCE((
        SELECT group_concat(a.username, ', ')
        FROM chihienbeli_course_accounts a
        WHERE a.course_id = c.id
          AND a.role = 'course_admin'
          AND a.is_active = 'true'
      ), '') AS admin_usernames,
      COALESCE((
        SELECT s.value
        FROM chihienbeli_settings s
        WHERE s.course_id = c.id AND s.key = 'zalo_support_phone'
        LIMIT 1
      ), '') AS zalo_support_phone,
      COALESCE((
        SELECT group_concat(sd.domain, ', ')
        FROM chihienbeli_system_domains sd
        WHERE sd.system_id = COALESCE(c.system_id, 'main') AND sd.is_active = 'true'
      ), (
        SELECT group_concat(d.domain, ', ')
        FROM chihienbeli_course_domains d
        WHERE d.course_id = c.id AND d.is_active = 'true'
      ), '') AS domains
    FROM chihienbeli_courses c
    ORDER BY COALESCE(c.system_id, 'main') ASC, c.created_at DESC
  `).all();
  return json({ ok: true, data: results || [] });
}
async function handleSaveCourse(request, env) {
  const body = await readJson(request);
  const systemId = normalizeCourse(body.system_id || body.system || body.user_id || body.tenant_id || 'main');
  const courseCode = normalizeCourse(body.course_code || body.public_course_code || body.id || body.slug || body.name || 'default');
  const id = makeCourseKey(systemId, courseCode);
  const slug = id; // slug nội bộ duy nhất để không trùng giữa nhiều user/hệ thống
  const name = String(body.name || '').trim();
  if (!name) return json({ ok: false, error: 'Thiếu tên khóa học' }, 400);
  await env.DB.prepare(`
    INSERT INTO chihienbeli_courses (id, system_id, course_code, slug, name, description, logo_url, banner_url, commitment_image_url, require_password, entry_password, allow_course_switch, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      system_id=excluded.system_id,
      course_code=excluded.course_code,
      slug=excluded.slug,
      name=excluded.name,
      description=excluded.description,
      logo_url=excluded.logo_url,
      banner_url=excluded.banner_url,
      commitment_image_url=excluded.commitment_image_url,
      require_password=excluded.require_password,
      entry_password=excluded.entry_password,
      allow_course_switch=excluded.allow_course_switch,
      status=excluded.status,
      updated_at=excluded.updated_at
  `).bind(
    id,
    systemId,
    courseCode,
    slug,
    name,
    String(body.description || ''),
    String(body.logo_url || ''),
    String(body.banner_url || ''),
    String(body.commitment_image_url ?? ''),
    truthy(body.require_password) ? 'true' : 'false',
    String(body.entry_password || ''),
    truthy(body.allow_course_switch ?? true) ? 'true' : 'false',
    String(body.status || 'active'),
    nowVN(),
    nowVN()
  ).run();
  await env.DB.prepare(`INSERT INTO chihienbeli_systems (id, name, description, status, created_at, updated_at) VALUES (?, ?, '', 'active', ?, ?) ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at`).bind(systemId, systemId.toUpperCase(), nowVN(), nowVN()).run();
  await ensureDefaultSettings(env, id);
  if (Object.prototype.hasOwnProperty.call(body, 'zalo_support_phone')) {
    await env.DB.prepare(`
      INSERT INTO chihienbeli_settings (course_id, key, value, updated_at)
      VALUES (?, 'zalo_support_phone', ?, ?)
      ON CONFLICT(course_id, key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
    `).bind(id, String(body.zalo_support_phone || '').trim(), nowVN()).run();
  }
  const adminUsername = String(body.admin_username || '').trim();
  const adminPassword = String(body.admin_password || '').trim();
  const adminDisplayName = String(body.admin_display_name || adminUsername).trim();
  let accountCreated = false;
  if (adminUsername || adminPassword) {
    if (!adminUsername || !adminPassword) {
      return json({ ok: false, error: 'Nếu tạo tài khoản quản trị khóa, cần nhập đủ tài khoản và mật khẩu' }, 400);
    }
    const adminPasswordHash = await hashPassword(env, adminPassword);
    await env.DB.prepare(`
      INSERT INTO chihienbeli_course_accounts (course_id, username, password, password_hash, display_name, role, is_active, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, username) DO UPDATE SET
        password=excluded.password,
        password_hash=excluded.password_hash,
        display_name=excluded.display_name,
        role=excluded.role,
        is_active=excluded.is_active,
        updated_at=excluded.updated_at
    `).bind(id, adminUsername, '', adminPasswordHash, adminDisplayName || adminUsername, 'course_admin', 'true', nowVN(), nowVN()).run();
    accountCreated = true;
  }
  const autoDomainEnabled = truthy(body.auto_domain ?? body.create_domain ?? true);
  const manualDomain = normalizeHost(body.domain || body.system_domain || body.course_domain || '');
  const systemDomain = manualDomain || makeSystemDomain(systemId, env);
  let domainResult = null;
  if (autoDomainEnabled && systemDomain) {
    domainResult = await upsertSystemDomain(env, systemId, systemDomain, manualDomain ? 'false' : 'true');
    const cf = await createCloudflareCname(env, systemDomain);
    const route = await createCloudflareWorkerRoute(env, systemDomain);
    domainResult.cloudflare = cf;
    domainResult.worker_route = route;
    // Giữ mapping course_domain phụ để các bản cũ vẫn resolve được nếu cần.
    await upsertCourseDomain(env, id, systemDomain, 'false');
    await writeAudit(env, request, request.auth || {}, 'system_domain_upsert', 'system', systemId, { course_id: id, domain: systemDomain, cloudflare: cf, route });
  }
  return json({ ok: true, data: { id, system_id: systemId, course_code: courseCode, slug, name, account_created: accountCreated, domain: systemDomain, public_link: makeSystemCoursePublicLink(systemId, courseCode, systemDomain, env), domain_result: domainResult } });
}
async function handleSaveSettings(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const settings = body.settings || {};
  const statements = [];
  for (const [key, value] of Object.entries(settings)) {
    statements.push(env.DB.prepare(`
      INSERT INTO chihienbeli_settings (course_id, key, value, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(course_id, key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
    `).bind(course.id, String(key), String(value ?? ''), nowVN()));
  }
  if (statements.length) await env.DB.batch(statements);
  if (body.visual && typeof body.visual === 'object') {
    const logoUrl = String(body.visual.logo_url || '').trim();
    const commitmentUrl = String(body.visual.commitment_image_url || '').trim();
    const nextName = String(body.visual.name || course.name || course.id).trim();
    const nextDescription = String(body.visual.description ?? course.description ?? '').trim();
    await env.DB.prepare(`
      UPDATE chihienbeli_courses
      SET name = ?, description = ?, logo_url = ?, commitment_image_url = ?, updated_at = ?
      WHERE id = ?
    `).bind(nextName || course.name, nextDescription, logoUrl, commitmentUrl, nowVN(), course.id).run();
  }
  return json({ ok: true, data: { count: statements.length } });
}
async function handleCourseLogin(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const username = String(body.username || '').trim();
  const password = String(body.password || '').trim();
  if (!username || !password) return json({ ok: false, error: 'Thiếu tài khoản hoặc mật khẩu' }, 400);
  const row = await env.DB.prepare(`
    SELECT course_id, username, display_name, role, is_active, password, password_hash
    FROM chihienbeli_course_accounts
    WHERE course_id = ? AND username = ? AND is_active = 'true'
    LIMIT 1
  `).bind(courseId, username).first();
  if (!row || !(await verifyPassword(env, password, row))) return json({ ok: false, error: 'Sai tài khoản/mật khẩu của khóa học' }, 401);
  const loginData = { course_id: row.course_id, username: row.username, display_name: row.display_name, role: row.role || 'course_admin', scope: 'course' };
  const token = await createSession(env, loginData, request);
  return json({ ok: true, data: { ...loginData, token, expires_in: SESSION_TTL_SECONDS } });
}
async function handleListCourseAccounts(env, url) {
  const courseId = normalizeCourse(url.searchParams.get('course') || url.searchParams.get('cource'));
  const { results } = await env.DB.prepare(`
    SELECT course_id, username, display_name, role, is_active, created_at, updated_at
    FROM chihienbeli_course_accounts
    WHERE course_id = ?
    ORDER BY created_at DESC
  `).bind(courseId).all();
  return json({ ok: true, data: results || [] });
}
async function handleImportCourseAccounts(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const rows = Array.isArray(body.rows) ? body.rows : [];
  if (!rows.length) return json({ ok: false, error: 'Không có tài khoản để import' }, 400);
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const statements = [];
  const seen = new Set();
  for (const raw of rows) {
    const username = String(raw.username || raw.user || raw.account || '').trim();
    const password = String(raw.password || raw.pass || '').trim();
    const displayName = String(raw.display_name || raw.name || username).trim();
    if (!username || !password || seen.has(username)) continue;
    seen.add(username);
    statements.push(env.DB.prepare(`
      INSERT INTO chihienbeli_course_accounts (course_id, username, password, display_name, role, is_active, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, username) DO UPDATE SET
        password=excluded.password,
        display_name=excluded.display_name,
        role=excluded.role,
        is_active=excluded.is_active,
        updated_at=excluded.updated_at
    `).bind(course.id, username, password, displayName, String(raw.role || 'course_admin'), truthy(raw.is_active ?? true) ? 'true' : 'false', nowVN(), nowVN()));
  }
  let count = 0;
  for (const chunk of chunkArray(statements, 50)) {
    if (chunk.length) { await env.DB.batch(chunk); count += chunk.length; }
  }
  return json({ ok: true, data: { count } });
}
function normalizeAuditorExtraFields(input) {
  let arr = [];
  if (Array.isArray(input)) arr = input;
  else if (typeof input === 'string') {
    try { const parsed = JSON.parse(input); arr = Array.isArray(parsed) ? parsed : []; }
    catch (_e) { arr = input.split(/\r?\n|;/).map(x => ({ label: x })); }
  }
  return arr.map((raw, idx) => {
    if (typeof raw === 'string') raw = { label: raw };
    const label = String(raw?.label || raw?.name || '').trim().slice(0, 80);
    const safeType = ['text','tel','email','number','textarea'].includes(String(raw?.type || 'text')) ? String(raw?.type || 'text') : 'text';
    const id = String(raw?.id || ('field_' + idx)).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 50) || ('field_' + idx);
    return { id, label, type: safeType, required: !!raw?.required, enabled: raw?.enabled === false ? false : true };
  }).filter(f => f.label);
}
function normalizeAuditorSupportRules(input) {
  let arr = [];
  if (Array.isArray(input)) arr = input;
  else if (typeof input === 'string') {
    const text = input.trim();
    if (!text) return [];
    try { const parsed = JSON.parse(text); arr = Array.isArray(parsed) ? parsed : []; }
    catch (_e) { arr = text.split(/\r?\n/).map((line, idx) => { const parts = line.split(';').map(x => x.trim()); return { id: 'support_' + idx, name: parts[0] || '', phone: parts[1] || '', rule: parts[2] || '', enabled: true }; }); }
  }
  return arr.map((raw, idx) => ({
    id: String(raw?.id || ('support_' + idx)).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 50) || ('support_' + idx),
    name: String(raw?.name || '').trim().slice(0, 80),
    phone: cleanPhone(raw?.phone || ''),
    rule: String(raw?.rule || '').trim().slice(0, 120),
    enabled: raw?.enabled === false ? false : true
  })).filter(x => (x.name || x.phone) && x.enabled !== false);
}
function pickAuditorSupport(rules, phone) {
  const active = normalizeAuditorSupportRules(rules);
  if (!active.length) return { name: '', phone: '' };
  const digits = cleanPhone(phone || '');
  for (const r of active) {
    const rule = String(r.rule || '').trim();
    if (!rule) continue;
    const tokens = rule.split(/[,|\s]+/).map(x => x.trim()).filter(Boolean);
    if (tokens.some(t => digits.endsWith(t) || digits.startsWith(t))) return { name: r.name || '', phone: r.phone || '' };
  }
  const last = Number((digits.match(/\d$/)||['0'])[0]);
  const idx = Number.isFinite(last) ? (last % active.length) : 0;
  const chosen = active[idx] || active[0];
  return { name: chosen.name || '', phone: chosen.phone || '' };
}
async function handleListAuditorLinks(env, url) {
  await ensureAuditorTables(env);
  const courseId = normalizeCourse(url.searchParams.get('course') || url.searchParams.get('cource') || 'default');
  const { results: links } = await env.DB.prepare(`
    SELECT * FROM chihienbeli_auditor_links
    WHERE course_id = ?
    ORDER BY created_at DESC
  `).bind(courseId).all();
  const { results: submissions } = await env.DB.prepare(`
    SELECT * FROM chihienbeli_auditor_submissions
    WHERE course_id = ?
    ORDER BY id DESC
  `).bind(courseId).all();
  return json({ ok: true, data: { links: links || [], submissions: submissions || [] } });
}
async function handleSaveAuditorLink(request, env) {
  await ensureAuditorTables(env);
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  let token = String(body.token || '').trim();
  if (!token) {
    for (let i = 0; i < 8; i++) {
      const candidate = makeToken('dt');
      const exists = await env.DB.prepare('SELECT token FROM chihienbeli_auditor_links WHERE token = ? LIMIT 1').bind(candidate).first();
      if (!exists) { token = candidate; break; }
    }
  }
  if (!token) return json({ ok: false, error: 'Không tạo được token link dự thính' }, 500);
  const title = String(body.title || 'Link dự thính').trim() || 'Link dự thính';
  const prefix = String(body.prefix ?? 'DT-').trim();
  const phoneDigits = Math.max(0, Math.min(12, Number(body.phone_digits ?? 4) || 0));
  const enableZoom = truthy(body.enable_zoom ?? true) ? 'true' : 'false';
  const enableHomework = truthy(body.enable_homework ?? false) ? 'true' : 'false';
  const extraFields = normalizeAuditorExtraFields(body.extra_fields).slice(0, 30);
  const extraFieldsJson = JSON.stringify(extraFields);
  const supportRules = normalizeAuditorSupportRules(body.support_rules).slice(0, 30);
  const supportRulesJson = JSON.stringify(supportRules);
  const isActive = truthy(body.is_active ?? true) ? 'true' : 'false';
  await env.DB.prepare(`
    INSERT INTO chihienbeli_auditor_links (token, course_id, title, prefix, phone_digits, enable_zoom, enable_homework, extra_fields_json, support_rules_json, is_active, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(token) DO UPDATE SET
      title=excluded.title,
      prefix=excluded.prefix,
      phone_digits=excluded.phone_digits,
      enable_zoom=excluded.enable_zoom,
      enable_homework=excluded.enable_homework,
      extra_fields_json=excluded.extra_fields_json,
      support_rules_json=excluded.support_rules_json,
      is_active=excluded.is_active,
      updated_at=excluded.updated_at
  `).bind(token, course.id, title, prefix, phoneDigits, enableZoom, enableHomework, extraFieldsJson, supportRulesJson, isActive, nowVN(), nowVN()).run();
  return json({ ok: true, data: { token, url: `/?audit=${encodeURIComponent(token)}` } });
}
async function handleDeleteAuditorLink(request, env) {
  await ensureAuditorTables(env);
  const body = await readJson(request);
  const token = String(body.token || '').trim();
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  if (!token) return json({ ok: false, error: 'Thiếu token link dự thính' }, 400);
  await env.DB.prepare('DELETE FROM chihienbeli_auditor_links WHERE token = ? AND course_id = ?').bind(token, courseId).run();
  await env.DB.prepare('DELETE FROM chihienbeli_auditor_submissions WHERE token = ? AND course_id = ?').bind(token, courseId).run();
  return json({ ok: true });
}
async function handlePublicAuditorLink(env, url) {
  await ensureAuditorTables(env);
  const token = String(url.searchParams.get('token') || url.searchParams.get('audit') || '').trim();
  if (!token) return json({ ok: false, error: 'Thiếu mã link dự thính' }, 400);
  const link = await env.DB.prepare('SELECT * FROM chihienbeli_auditor_links WHERE token = ? AND is_active = \'true\' LIMIT 1').bind(token).first();
  if (!link) return json({ ok: false, error: 'Link dự thính không tồn tại hoặc đã bị khóa' }, 404);
  const course = await ensureCourse(env, link.course_id);
  if (!course || course.status !== 'active') return json({ ok: false, error: 'Khóa học không tồn tại hoặc đang bị khóa' }, 404);
  const settings = await getSettingsObject(env, course.id);
  const homeworkQuestions = await getHomeworkQuestions(env, course.id);
  return json({ ok: true, data: { link, course, settings, homework_questions: homeworkQuestions } });
}
async function handleAuditorRegister(request, env) {
  await ensureAuditorTables(env);
  const body = await readJson(request);
  const token = String(body.token || '').trim();
  const name = cleanZoomName(body.name || '');
  const phone = cleanPhone(body.phone || '');
  const extraDataObj = (body.extra_data && typeof body.extra_data === 'object') ? body.extra_data : {};
  const extraDataJson = JSON.stringify(extraDataObj);
  if (!token || !name || !phone) return json({ ok: false, error: 'Vui lòng nhập đủ tên và số điện thoại' }, 400);
  const link = await env.DB.prepare('SELECT * FROM chihienbeli_auditor_links WHERE token = ? AND is_active = \'true\' LIMIT 1').bind(token).first();
  if (!link) return json({ ok: false, error: 'Link dự thính không tồn tại hoặc đã bị khóa' }, 404);
  const generated = buildAuditorStudentId(link, name, phone);
  const support = pickAuditorSupport(link.support_rules_json || '', phone);
  await env.DB.prepare(`
    INSERT INTO chihienbeli_auditor_submissions (token, course_id, name, phone, generated_student_id, extra_data_json, support_name, support_phone, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(token, phone) DO UPDATE SET
      name=excluded.name,
      generated_student_id=excluded.generated_student_id,
      extra_data_json=excluded.extra_data_json,
      support_name=excluded.support_name,
      support_phone=excluded.support_phone
  `).bind(token, link.course_id, name, phone, generated, extraDataJson, support.name, support.phone, nowVN()).run();
  const row = await env.DB.prepare('SELECT * FROM chihienbeli_auditor_submissions WHERE token = ? AND phone = ? LIMIT 1').bind(token, phone).first();
  return json({ ok: true, data: { submission: row, generated_student_id: generated, link } });
}
async function handleAuditorHomeworkTouch(request, env) {
  await ensureAuditorTables(env);
  const body = await readJson(request);
  const token = String(body.token || '').trim();
  const generated = String(body.generated_student_id || body.student_id || '').trim();
  if (!token || !generated) return json({ ok: false, error: 'Thiếu dữ liệu dự thính' }, 400);
  await env.DB.prepare('UPDATE chihienbeli_auditor_submissions SET last_homework_at = ? WHERE token = ? AND generated_student_id = ?')
    .bind(nowVN(), token, generated).run();
  return json({ ok: true });
}
async function handleSaveStudent(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const id = String(body.id || '').trim();
  const name = String(body.name || '').trim();
  if (!id || !name) return json({ ok: false, error: 'Thiếu mã hoặc tên học viên' }, 400);
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const originalId = String(body.original_id || id).trim();
  if (originalId && originalId !== id) {
    await env.DB.prepare('DELETE FROM chihienbeli_students WHERE course_id = ? AND id = ?').bind(course.id, originalId).run();
  }
  await env.DB.prepare(`
    INSERT INTO chihienbeli_students (course_id, id, name, group_name, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(course_id, id) DO UPDATE SET name=excluded.name, group_name=excluded.group_name, updated_at=excluded.updated_at
  `).bind(course.id, id, name, String(body.group_name || body.group || 'Khác'), nowVN(), nowVN()).run();
  return json({ ok: true });
}
async function handleImportStudents(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const rows = Array.isArray(body.rows) ? body.rows : [];
  if (!rows.length) return json({ ok: false, error: 'Không có dữ liệu import' }, 400);
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const statements = [];
  for (const raw of rows) {
    const id = String(raw.id || raw.ma_hv || raw['Mã HV'] || raw['Mã học viên'] || '').trim();
    const name = String(raw.name || raw.ten || raw['Tên Học Viên'] || raw['Tên học viên'] || '').trim();
    const group = String(raw.group_name || raw.group || raw['Nhóm'] || 'Khác').trim() || 'Khác';
    if (!id || !name) continue;
    statements.push(env.DB.prepare(`
      INSERT INTO chihienbeli_students (course_id, id, name, group_name, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, id) DO UPDATE SET name=excluded.name, group_name=excluded.group_name, updated_at=excluded.updated_at
    `).bind(course.id, id, name, group, nowVN(), nowVN()));
  }
  let count = 0;
  for (const chunk of chunkArray(statements, 50)) {
    if (chunk.length) {
      await env.DB.batch(chunk);
      count += chunk.length;
    }
  }
  return json({ ok: true, data: { count } });
}
async function handleDeleteStudent(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const id = String(body.id || '').trim();
  if (!id) return json({ ok: false, error: 'Thiếu mã học viên' }, 400);
  await env.DB.prepare('DELETE FROM chihienbeli_students WHERE course_id = ? AND id = ?').bind(courseId, id).run();
  return json({ ok: true });
}
async function handleAttendance(request, env, ctx) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const studentId = String(body.student_id || '').trim();
  const dateStr = String(body.date_str || '').trim();
  const timeStr = String(body.time_str || '').trim();
  if (!studentId || !dateStr || !timeStr) return json({ ok: false, error: 'Thiếu dữ liệu điểm danh' }, 400);
  const createdAtVN = nowVN();
  const auditorToken = String(body.auditor_token || body.token || '').trim();
  await env.DB.prepare(`
    INSERT INTO chihienbeli_attendance_history (course_id, student_id, date_str, time_str, is_valid, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(course_id, student_id, date_str, time_str) DO UPDATE SET is_valid=excluded.is_valid, created_at=excluded.created_at
  `).bind(courseId, studentId, dateStr, timeStr, truthy(body.is_valid) ? 1 : 0, createdAtVN).run();
  if (auditorToken) {
    try {
      await ensureAuditorTables(env);
      await env.DB.prepare('UPDATE chihienbeli_auditor_submissions SET last_zoom_at = ? WHERE token = ? AND generated_student_id = ?')
        .bind(createdAtVN, auditorToken, studentId).run();
    } catch (err) {
      console.log('Auditor last_zoom update skipped:', err.message || err);
    }
  }
  // Google Sheet chỉ chạy nền. Dù Google bị quota/limit/lỗi OAuth cũng KHÔNG được làm hỏng điểm danh hoặc chặn mở Zoom.
  try {
    const job = appendAttendanceToGoogleSheet(env, courseId, { student_id: studentId, date_str: dateStr, time_str: timeStr, created_at: createdAtVN, sheet_time: createdAtVN })
      .catch(err => console.log('Google Sheet attendance sync failed:', err.message || err));
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
  } catch (err) {
    console.log('Google Sheet attendance sync skipped:', err.message || err);
  }
  return json({ ok: true });
}
function parseZoomDateTime(raw) {
  const text = String(raw || '').trim();
  if (!text) return null;
  // Nhận dạng: 2026-05-01 18:31:04 hoặc 2026/05/01 18:31:04
  let m = text.match(/^(\d{4})[-\/](\d{1,2})[-\/](\d{1,2})[ T]+(\d{1,2}):(\d{1,2})(?::(\d{1,2}))?/);
  if (m) {
    const [, y, mo, d, h, mi, se = '00'] = m;
    return {
      date_str: `${String(d).padStart(2, '0')}/${String(mo).padStart(2, '0')}/${y}`,
      time_str: `${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(se).padStart(2, '0')}`,
      created_at: `${y}-${String(mo).padStart(2, '0')}-${String(d).padStart(2, '0')} ${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(se).padStart(2, '0')}`
    };
  }
  // Nhận dạng: 01/05/2026 18:31:04
  m = text.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})[ T]+(\d{1,2}):(\d{1,2})(?::(\d{1,2}))?/);
  if (m) {
    const [, d, mo, y, h, mi, se = '00'] = m;
    return {
      date_str: `${String(d).padStart(2, '0')}/${String(mo).padStart(2, '0')}/${y}`,
      time_str: `${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(se).padStart(2, '0')}`,
      created_at: `${y}-${String(mo).padStart(2, '0')}-${String(d).padStart(2, '0')} ${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(se).padStart(2, '0')}`
    };
  }
  return null;
}
async function handleImportZoomAttendance(request, env) {
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const rows = Array.isArray(body.rows) ? body.rows : [];
  if (!rows.length) return json({ ok: false, error: 'Không có dữ liệu điểm danh Zoom' }, 400);
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học không tồn tại' }, 404);
  const statements = [];
  const skipped = [];
  const seen = new Set();
  for (let i = 0; i < rows.length; i++) {
    const raw = rows[i] || {};
    const studentId = String(
      raw.student_id || raw.id || raw.ma_hoc_vien || raw['Mã học viên'] || raw['Ma hoc vien'] || raw['Mã HV'] || ''
    ).trim();
    const rawTime = String(
      raw.zoom_time || raw.datetime || raw.time || raw['Thời gian vào zoom'] || raw['Thoi gian vao zoom'] || ''
    ).trim();
    const parsed = parseZoomDateTime(rawTime);
    if (!studentId || !parsed) {
      skipped.push({ line: i + 1, student_id: studentId, time: rawTime });
      continue;
    }
    const dedupeKey = `${course.id}||${studentId}||${parsed.date_str}||${parsed.time_str}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    statements.push(env.DB.prepare(`
      INSERT INTO chihienbeli_attendance_history (course_id, student_id, date_str, time_str, is_valid, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, student_id, date_str, time_str) DO UPDATE SET
        is_valid=excluded.is_valid,
        created_at=excluded.created_at
    `).bind(course.id, studentId, parsed.date_str, parsed.time_str, 1, parsed.created_at));
  }
  let count = 0;
  for (const chunk of chunkArray(statements, 40)) {
    if (chunk.length) {
      await env.DB.batch(chunk);
      count += chunk.length;
    }
  }
  return json({ ok: true, data: { count, skipped_count: skipped.length, skipped: skipped.slice(0, 20) } });
}
async function handleHomework(request, env, ctx) {
  await ensureHomeworkDynamicColumns(env);
  const body = await readJson(request);
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const studentId = String(body.student_id || '').trim();
  const dateStr = String(body.date_str || '').trim();
  if (!studentId || !dateStr) return json({ ok: false, error: 'Thiếu học viên hoặc ngày' }, 400);
  const answers = (body.answers && typeof body.answers === 'object') ? body.answers : {
    wakeup_answer: body.wakeup_answer || '',
    movement_answer: body.movement_answer || '',
    silence_answer: body.silence_answer || '',
    event_answer: body.event_answer || '',
    zoom_lesson_answer: body.zoom_lesson_answer || '',
    gratitude_answer: body.gratitude_answer || '',
    score_answer: body.score_answer || '',
    tomorrow_tasks_answer: body.tomorrow_tasks_answer || ''
  };
  const answersJson = JSON.stringify(answers || {});
  const createdAtVN = nowVN();
  await env.DB.prepare(`
    INSERT INTO chihienbeli_homework_answers (
      course_id, student_id, student_name, group_name, wakeup_answer, movement_answer, silence_answer,
      event_answer, zoom_lesson_answer, gratitude_answer, score_answer, tomorrow_tasks_answer,
      answers_json, date_str, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(course_id, student_id, date_str) DO UPDATE SET
      student_name=excluded.student_name,
      group_name=excluded.group_name,
      wakeup_answer=excluded.wakeup_answer,
      movement_answer=excluded.movement_answer,
      silence_answer=excluded.silence_answer,
      event_answer=excluded.event_answer,
      zoom_lesson_answer=excluded.zoom_lesson_answer,
      gratitude_answer=excluded.gratitude_answer,
      score_answer=excluded.score_answer,
      tomorrow_tasks_answer=excluded.tomorrow_tasks_answer,
      answers_json=excluded.answers_json,
      updated_at=excluded.updated_at
  `).bind(
    courseId,
    studentId,
    String(body.student_name || ''),
    String(body.group_name || 'Khác'),
    String(answers.wakeup_answer || ''),
    String(answers.movement_answer || ''),
    String(answers.silence_answer || ''),
    String(answers.event_answer || ''),
    String(answers.zoom_lesson_answer || ''),
    String(answers.gratitude_answer || ''),
    String(answers.score_answer || ''),
    String(answers.tomorrow_tasks_answer || ''),
    answersJson,
    dateStr,
    createdAtVN,
    createdAtVN
  ).run();
  const job = appendHomeworkToGoogleSheet(env, courseId, {
    student_id: studentId,
    student_name: String(body.student_name || ''),
    group_name: String(body.group_name || 'Khác'),
    date_str: dateStr,
    answers,
    created_at: createdAtVN,
    sheet_time: createdAtVN
  });
  if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job.catch(err => console.log('Google Sheet homework sync failed:', err.message || err)));
  else await job.catch(() => {});
  return json({ ok: true });
}
function extractSpreadsheetId(input) {
  const text = String(input || '').trim();
  if (!text) return '';
  const m = text.match(/\/spreadsheets\/d\/([a-zA-Z0-9-_]+)/);
  if (m) return m[1];
  if (/^[a-zA-Z0-9-_]{20,}$/.test(text)) return text;
  return '';
}
function quoteSheetName(name) {
  return `'${String(name || 'Sheet1').replace(/'/g, "''")}'`;
}
function vnDateTimeToIsoLike(dateStr, timeStr) {
  const m = String(dateStr || '').match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  const t = String(timeStr || '').trim() || '00:00:00';
  if (!m) return `${dateStr} ${t}`.trim();
  return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')} ${t}`;
}
function formUrlEncoded(obj) {
  return Object.entries(obj).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
}
function base64UrlFromBytes(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function base64UrlFromString(text) {
  return base64UrlFromBytes(new TextEncoder().encode(text));
}
function pemToArrayBuffer(pem) {
  const cleaned = String(pem || '')
    .replace(/\\n/g, '\n')
    .replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
async function getGoogleAccessToken(env) {
  const clientEmail = String(env.GOOGLE_SERVICE_ACCOUNT_EMAIL || '').trim();
  const privateKey = String(env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY || '').trim();
  if (!clientEmail || !privateKey) {
    throw new Error('Thiếu Google Service Account secrets. Cần GOOGLE_SERVICE_ACCOUNT_EMAIL và GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY.');
  }
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: clientEmail,
    scope: 'https://www.googleapis.com/auth/spreadsheets',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  };
  const unsigned = `${base64UrlFromString(JSON.stringify(header))}.${base64UrlFromString(JSON.stringify(claim))}`;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(privateKey),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
  const assertion = `${unsigned}.${base64UrlFromBytes(new Uint8Array(signature))}`;
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formUrlEncoded({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion
    })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) throw new Error(data.error_description || data.error || 'Không lấy được Google access token bằng Service Account');
  return data.access_token;
}
async function googleSheetsFetch(env, path, options = {}) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`https://sheets.googleapis.com/v4/spreadsheets/${path}`, {
    ...options,
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      ...(options.headers || {})
    }
  });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { raw: text }; }
  if (!res.ok) throw new Error(data?.error?.message || data?.error || text || `Google Sheets API lỗi ${res.status}`);
  return data;
}
async function ensureGoogleSheetTab(env, spreadsheetId, sheetName) {
  const meta = await googleSheetsFetch(env, `${spreadsheetId}?fields=sheets.properties.title`);
  const found = (meta.sheets || []).some(s => s?.properties?.title === sheetName);
  if (found) return;
  await googleSheetsFetch(env, `${spreadsheetId}:batchUpdate`, {
    method: 'POST',
    body: JSON.stringify({ requests: [{ addSheet: { properties: { title: sheetName } } }] })
  });
}
async function ensureGoogleHeaders(env, spreadsheetId, sheetName, headers) {
  await ensureGoogleSheetTab(env, spreadsheetId, sheetName);
  const range = `${encodeURIComponent(`${quoteSheetName(sheetName)}!A1:${columnName(headers.length)}1`)}`;
  const existing = await googleSheetsFetch(env, `${spreadsheetId}/values/${range}`).catch(() => ({ values: [] }));
  const first = existing.values?.[0] || [];
  if (first.length) return;
  await googleSheetsFetch(env, `${spreadsheetId}/values/${range}?valueInputOption=RAW`, {
    method: 'PUT',
    body: JSON.stringify({ values: [headers] })
  });
}
function columnName(n) {
  let s = '';
  while (n > 0) {
    const r = (n - 1) % 26;
    s = String.fromCharCode(65 + r) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s || 'A';
}
async function appendGoogleRows(env, spreadsheetId, sheetName, headers, rows) {
  if (!rows.length) return;
  await ensureGoogleHeaders(env, spreadsheetId, sheetName, headers);
  const range = encodeURIComponent(`${quoteSheetName(sheetName)}!A1`);
  await googleSheetsFetch(env, `${spreadsheetId}/values/${range}:append?valueInputOption=RAW&insertDataOption=INSERT_ROWS`, {
    method: 'POST',
    body: JSON.stringify({ values: rows })
  });
}
async function getGoogleSheetConfig(env, courseId) {
  const settings = await getSettingsObject(env, courseId);
  if (!truthy(settings.google_sheet_enabled)) return null;
  const spreadsheetId = extractSpreadsheetId(settings.google_sheet_url);
  if (!spreadsheetId) return null;
  return {
    spreadsheetId,
    attendanceSheet: String(settings.google_attendance_sheet_name || 'Diem danh Zoom').trim() || 'Diem danh Zoom',
    homeworkSheet: String(settings.google_homework_sheet_name || 'Bai tap').trim() || 'Bai tap'
  };
}
async function appendAttendanceToGoogleSheet(env, courseId, item) {
  const cfg = await getGoogleSheetConfig(env, courseId);
  if (!cfg) return;
  const headers = ['Mã học viên', 'Thời gian vào zoom'];
  // Luôn ưu tiên giờ Việt Nam do Worker tạo khi bấm Zoom, tránh lệch timezone từ thiết bị học viên.
  const sheetTime = String(item.sheet_time || item.created_at || vnDateTimeToIsoLike(item.date_str, item.time_str) || nowVN());
  const rows = [[String(item.student_id || ''), sheetTime]];
  await appendGoogleRows(env, cfg.spreadsheetId, cfg.attendanceSheet, headers, rows);
}
async function appendHomeworkToGoogleSheet(env, courseId, item) {
  const cfg = await getGoogleSheetConfig(env, courseId);
  if (!cfg) return;
  // Sheet bài tập dùng dạng log gọn như sheet điểm danh: Mã học viên + thời gian làm bài theo giờ Việt Nam.
  const headers = ['Mã học viên', 'Thời gian làm bài'];
  const sheetTime = String(item.sheet_time || item.created_at || nowVN());
  const row = [String(item.student_id || ''), sheetTime];
  await appendGoogleRows(env, cfg.spreadsheetId, cfg.homeworkSheet, headers, [row]);
}
function handleGoogleSheetInfo(env) {
  const email = String(env.GOOGLE_SERVICE_ACCOUNT_EMAIL || '').trim();
  return json({
    ok: true,
    configured: !!email,
    service_account_email: email,
    message: email
      ? 'Nếu Google Sheet đang để riêng tư, hãy share quyền Editor cho email service account này.'
      : 'Chưa cấu hình GOOGLE_SERVICE_ACCOUNT_EMAIL trong Cloudflare Secret.'
  });
}
async function handleGoogleSheetTest(request, env, ctx) {
  try {
    const body = await readJson(request);
    const courseId = normalizeCourse(body.course_id || body.course || 'default');
    const settings = body.settings && typeof body.settings === 'object' ? body.settings : null;
    if (settings) {
      const statements = [];
      for (const [key, value] of Object.entries(settings)) {
        statements.push(env.DB.prepare(`
          INSERT INTO chihienbeli_settings (course_id, key, value, updated_at)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(course_id, key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
        `).bind(courseId, String(key), String(value ?? ''), nowVN()));
      }
      if (statements.length) await env.DB.batch(statements);
    }
    const cfg = await getGoogleSheetConfig(env, courseId);
    if (!cfg) {
      return json({
        ok: false,
        error: 'Chưa bật Google Sheet hoặc link Sheet chưa hợp lệ. Hãy bật công tắc, dán đúng link Google Sheet và nhập tên sheet.'
      }, 400);
    }
    const missing = [];
    if (!env.GOOGLE_SERVICE_ACCOUNT_EMAIL) missing.push('GOOGLE_SERVICE_ACCOUNT_EMAIL');
    if (!env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY) missing.push('GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY');
    if (missing.length) {
      return json({
        ok: false,
        error: `Thiếu Cloudflare Secret: ${missing.join(', ')}. Chưa thể ghi Google Sheet.`,
        missing,
        hint: 'Tạo Service Account trong Google Cloud, share Google Sheet quyền Editor cho email service account, rồi set 2 secret này.'
      }, 400);
    }
    const testTimeVN = nowVN();
    const attendanceTestRow = ['TEST', testTimeVN];
    const homeworkTestRow = ['TEST', testTimeVN];
    const job = Promise.allSettled([
      appendGoogleRows(env, cfg.spreadsheetId, cfg.attendanceSheet, ['Mã học viên', 'Thời gian vào zoom'], [attendanceTestRow]),
      appendGoogleRows(env, cfg.spreadsheetId, cfg.homeworkSheet, ['Mã học viên', 'Thời gian làm bài'], [homeworkTestRow])
    ]).then(results => {
      const failed = results.filter(r => r.status === 'rejected');
      if (failed.length) console.log('Google Sheet test write partial failure:', failed.map(f => f.reason?.message || f.reason).join(' | '));
    }).catch(err => console.log('Google Sheet test write failed:', err?.message || err));
    // Tuyệt đối không chờ Google ở request chính để tránh Worker 1101 / trắng màn / timeout.
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
    else job.catch(() => {});
    return json({
      ok: true,
      message: 'Đã lưu cấu hình và gửi lệnh ghi thử sang cả Sheet Điểm Danh và Sheet Bài Tập ở nền. Dòng TEST dùng giờ Việt Nam.',
      attendance_sheet: cfg.attendanceSheet,
      homework_sheet: cfg.homeworkSheet,
      test_time_vn: testTimeVN
    });
  } catch (error) {
    return json({
      ok: false,
      error: error?.message || String(error),
      hint: 'Lỗi đã được bắt lại bằng JSON, không để Worker văng 1101.'
    }, 500);
  }
}
async function handleReport(env, url) {
  const courseId = normalizeCourse(url.searchParams.get('course') || url.searchParams.get('cource'));
  const start = String(url.searchParams.get('start') || '').trim();
  const end = String(url.searchParams.get('end') || '').trim();
  const attendanceParams = [courseId];
  let attendanceWhere = 'WHERE course_id = ?';
  if (start) { attendanceWhere += ' AND date_str >= ?'; attendanceParams.push(start); }
  if (end) { attendanceWhere += ' AND date_str <= ?'; attendanceParams.push(end); }
  const homeworkParams = [courseId];
  let homeworkWhere = 'WHERE course_id = ?';
  if (start) { homeworkWhere += ' AND date_str >= ?'; homeworkParams.push(start); }
  if (end) { homeworkWhere += ' AND date_str <= ?'; homeworkParams.push(end); }
  const { results } = await env.DB.prepare(`
    SELECT student_id, date_str, time_str, is_valid, created_at
    FROM chihienbeli_attendance_history
    ${attendanceWhere}
    ORDER BY date_str DESC, time_str DESC
  `).bind(...attendanceParams).all();
  const { results: students } = await env.DB.prepare(`
    SELECT id, name, group_name
    FROM chihienbeli_students
    WHERE course_id = ?
    ORDER BY group_name ASC, name ASC, id ASC
  `).bind(courseId).all();
  const { results: attendanceAgg } = await env.DB.prepare(`
    SELECT student_id,
           COUNT(*) AS attendance_count,
           SUM(CASE WHEN is_valid IN ('true','1',1) THEN 1 ELSE 0 END) AS valid_count,
           SUM(CASE WHEN is_valid IN ('true','1',1) THEN 0 ELSE 1 END) AS invalid_count
    FROM chihienbeli_attendance_history
    ${attendanceWhere}
    GROUP BY student_id
  `).bind(...attendanceParams).all();
  const { results: homeworkAgg } = await env.DB.prepare(`
    SELECT student_id,
           COUNT(*) AS homework_count,
           MAX(date_str) AS latest_homework_date
    FROM chihienbeli_homework_answers
    ${homeworkWhere}
    GROUP BY student_id
  `).bind(...homeworkParams).all();
  const { results: homeworkRows } = await env.DB.prepare(`
    SELECT student_id, date_str, created_at
    FROM chihienbeli_homework_answers
    ${homeworkWhere}
    ORDER BY date_str ASC, student_id ASC
  `).bind(...homeworkParams).all();
  const attendanceMap = new Map((attendanceAgg || []).map(r => [String(r.student_id), r]));
  const homeworkMap = new Map((homeworkAgg || []).map(r => [String(r.student_id), r]));
  const knownIds = new Set([...(students || []).map(s => String(s.id)), ...attendanceMap.keys(), ...homeworkMap.keys()]);
  const studentById = new Map((students || []).map(s => [String(s.id), s]));
  const studentSummary = [...knownIds].sort((a, b) => {
    const sa = studentById.get(a), sb = studentById.get(b);
    return String(sa?.group_name || '').localeCompare(String(sb?.group_name || ''), 'vi') || String(sa?.name || a).localeCompare(String(sb?.name || b), 'vi');
  }).map(id => {
    const s = studentById.get(id) || {};
    const a = attendanceMap.get(id) || {};
    const h = homeworkMap.get(id) || {};
    return {
      student_id: id,
      student_name: s.name || id,
      group_name: s.group_name || '',
      attendance_count: Number(a.attendance_count || 0),
      valid_count: Number(a.valid_count || 0),
      invalid_count: Number(a.invalid_count || 0),
      homework_count: Number(h.homework_count || 0),
      latest_homework_date: h.latest_homework_date || ''
    };
  });
  const totalValid = (results || []).filter(r => truthy(r.is_valid)).length;
  const totalInvalid = (results || []).length - totalValid;
  const homeworkDoneStudents = studentSummary.filter(r => Number(r.homework_count || 0) > 0).length;
  const homeworkMissingStudents = Math.max(0, studentSummary.length - homeworkDoneStudents);
  return json({ ok: true, data: { rows: results || [], homeworkRows: homeworkRows || [], totalValid, totalInvalid, studentSummary, homeworkDoneStudents, homeworkMissingStudents, totalStudents: studentSummary.length } });
}
function getEntity(body) {
  const entity = String(body.entity || '').trim();
  if (!ENTITIES[entity]) throw new Error(`Entity không hỗ trợ: ${entity}`);
  return entity;
}
async function handleSyncSupabasePage(request, env) {
  const body = await readJson(request);
  const supabaseUrl = String(body.supabaseUrl || '').trim().replace(/\/$/, '');
  const supabaseAnonKey = String(body.supabaseAnonKey || '').trim();
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const sourcePrefix = slugSourcePrefix(body.sourcePrefix || 'ngochoa5am');
  const entity = getEntity(body);
  const offset = Math.max(0, Number(body.offset || 0));
  const limit = clampNumber(body.limit || 50, 10, 100);
  if (!supabaseUrl || !supabaseAnonKey) return json({ ok: false, error: 'Thiếu Supabase URL hoặc anon key' }, 400);
  const course = await ensureCourse(env, courseId);
  if (!course) return json({ ok: false, error: 'Khóa học đích không tồn tại' }, 404);
  const sourceTable = ENTITIES[entity].sourceTable(sourcePrefix);
  const { rows, total } = await fetchSupabasePage(supabaseUrl, supabaseAnonKey, sourceTable, entity, offset, limit);
  const statements = [];
  for (const raw of rows) {
    const stmt = buildSyncStatement(env, entity, course.id, raw);
    if (stmt) statements.push(stmt);
  }
  let written = 0;
  for (const chunk of chunkArray(statements, 10)) {
    if (chunk.length) {
      await env.DB.batch(chunk);
      written += chunk.length;
    }
  }
  const nextOffset = offset + rows.length;
  return json({
    ok: true,
    entity,
    sourceTable,
    course_id: course.id,
    offset,
    limit,
    total,
    fetched: rows.length,
    written,
    nextOffset,
    done: rows.length < limit || nextOffset >= total
  });
}
async function handleReconcileSupabase(request, env) {
  const body = await readJson(request);
  const supabaseUrl = String(body.supabaseUrl || '').trim().replace(/\/$/, '');
  const supabaseAnonKey = String(body.supabaseAnonKey || '').trim();
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const sourcePrefix = slugSourcePrefix(body.sourcePrefix || 'ngochoa5am');
  if (!supabaseUrl || !supabaseAnonKey) return json({ ok: false, error: 'Thiếu Supabase URL hoặc anon key' }, 400);
  const summary = {};
  for (const entity of Object.keys(ENTITIES)) {
    const sourceTable = ENTITIES[entity].sourceTable(sourcePrefix);
    const supabase = await getSupabaseCount(supabaseUrl, supabaseAnonKey, sourceTable);
    const d1 = await getD1EntityCount(env, entity, courseId);
    summary[entity] = { label: ENTITIES[entity].label, sourceTable, supabase, d1, diff: supabase - d1, status: supabase === d1 ? 'OK' : 'LECH_SO_LUONG' };
  }
  return json({ ok: true, summary });
}
async function handleReconcileSupabasePage(request, env) {
  const body = await readJson(request);
  const supabaseUrl = String(body.supabaseUrl || '').trim().replace(/\/$/, '');
  const supabaseAnonKey = String(body.supabaseAnonKey || '').trim();
  const courseId = normalizeCourse(body.course_id || body.course || 'default');
  const sourcePrefix = slugSourcePrefix(body.sourcePrefix || 'ngochoa5am');
  const entity = getEntity(body);
  const offset = Math.max(0, Number(body.offset || 0));
  const limit = clampNumber(body.limit || 30, 10, 50);
  if (!supabaseUrl || !supabaseAnonKey) return json({ ok: false, error: 'Thiếu Supabase URL hoặc anon key' }, 400);
  const sourceTable = ENTITIES[entity].sourceTable(sourcePrefix);
  const { rows, total } = await fetchSupabasePage(supabaseUrl, supabaseAnonKey, sourceTable, entity, offset, limit);
  const missingInD1 = [];
  const differentInD1 = [];
  for (const raw of rows) {
    const d1Row = await findD1RowByEntityKey(env, entity, courseId, raw);
    if (!d1Row) {
      missingInD1.push(compactEntityRow(entity, raw));
      continue;
    }
    const diffs = diffEntity(entity, raw, d1Row);
    if (Object.keys(diffs).length) differentInD1.push({ key: compactEntityRow(entity, raw), diffs });
  }
  const nextOffset = offset + rows.length;
  return json({ ok: true, entity, sourceTable, checked: rows.length, total, offset, nextOffset, done: rows.length < limit || nextOffset >= total, missingInD1, differentInD1 });
}
function slugSourcePrefix(value) {
  return String(value || 'ngochoa5am').trim().replace(/[^a-zA-Z0-9_]/g, '') || 'ngochoa5am';
}
function getOrderColumn(entity) {
  if (entity === 'settings') return 'key';
  if (entity === 'students') return 'id';
  return 'id';
}
async function fetchSupabasePage(baseUrl, anonKey, sourceTable, entity, offset, limit) {
  const from = offset;
  const to = offset + limit - 1;
  const orderColumn = getOrderColumn(entity);
  const url = `${baseUrl}/rest/v1/${encodeURIComponent(sourceTable)}?select=*&order=${encodeURIComponent(orderColumn)}.asc.nullsfirst`;
  const res = await fetch(url, { headers: { ...supabaseHeaders(anonKey, true), Range: `${from}-${to}` } });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`Không đọc được bảng ${sourceTable}: ${res.status} ${text.slice(0, 300)}`);
  }
  let rows = [];
  try { rows = await res.json(); } catch { throw new Error(`Supabase trả dữ liệu không phải JSON ở bảng ${sourceTable}`); }
  const total = parseContentRangeTotal(res.headers.get('content-range') || '', rows.length, offset);
  return { rows, total };
}
async function getSupabaseCount(baseUrl, anonKey, sourceTable) {
  const url = `${baseUrl}/rest/v1/${encodeURIComponent(sourceTable)}?select=*`;
  const res = await fetch(url, { method: 'HEAD', headers: { ...supabaseHeaders(anonKey, true), Range: '0-0' } });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`Không đếm được bảng ${sourceTable}: ${res.status} ${text.slice(0, 200)}`);
  }
  return parseContentRangeTotal(res.headers.get('content-range') || '', 0, 0);
}
async function getD1EntityCount(env, entity, courseId) {
  const tableMap = {
    settings: 'chihienbeli_settings',
    students: 'chihienbeli_students',
    attendance: 'chihienbeli_attendance_history',
    homework: 'chihienbeli_homework_answers'
  };
  const row = await env.DB.prepare(`SELECT COUNT(*) AS total FROM ${tableMap[entity]} WHERE course_id = ?`).bind(courseId).first();
  return Number(row?.total || 0);
}
function buildSyncStatement(env, entity, courseId, raw) {
  if (entity === 'settings') {
    if (!raw.key) return null;
    return env.DB.prepare(`
      INSERT INTO chihienbeli_settings (course_id, key, value, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(course_id, key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
    `).bind(courseId, String(raw.key), String(raw.value ?? ''), String(raw.updated_at || nowVN()));
  }
  if (entity === 'students') {
    if (!raw.id) return null;
    return env.DB.prepare(`
      INSERT INTO chihienbeli_students (course_id, id, name, group_name, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, id) DO UPDATE SET name=excluded.name, group_name=excluded.group_name, updated_at=excluded.updated_at
    `).bind(courseId, String(raw.id), String(raw.name || ''), String(raw.group_name || raw.group || 'Khác'), String(raw.created_at || nowVN()), String(raw.updated_at || nowVN()));
  }
  if (entity === 'attendance') {
    if (!raw.student_id || !raw.date_str) return null;
    return env.DB.prepare(`
      INSERT INTO chihienbeli_attendance_history (course_id, student_id, date_str, time_str, is_valid, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, student_id, date_str, time_str) DO UPDATE SET is_valid=excluded.is_valid, created_at=excluded.created_at
    `).bind(courseId, String(raw.student_id), String(raw.date_str), String(raw.time_str || ''), truthy(raw.is_valid) ? 1 : 0, String(raw.created_at || nowVN()));
  }
  if (entity === 'homework') {
    if (!raw.student_id || !raw.date_str) return null;
    return env.DB.prepare(`
      INSERT INTO chihienbeli_homework_answers (
        course_id, student_id, student_name, group_name, wakeup_answer, movement_answer, silence_answer,
        event_answer, zoom_lesson_answer, gratitude_answer, score_answer, tomorrow_tasks_answer,
        date_str, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(course_id, student_id, date_str) DO UPDATE SET
        student_name=excluded.student_name,
        group_name=excluded.group_name,
        wakeup_answer=excluded.wakeup_answer,
        movement_answer=excluded.movement_answer,
        silence_answer=excluded.silence_answer,
        event_answer=excluded.event_answer,
        zoom_lesson_answer=excluded.zoom_lesson_answer,
        gratitude_answer=excluded.gratitude_answer,
        score_answer=excluded.score_answer,
        tomorrow_tasks_answer=excluded.tomorrow_tasks_answer,
        updated_at=excluded.updated_at
    `).bind(
      courseId,
      String(raw.student_id),
      String(raw.student_name || ''),
      String(raw.group_name || 'Khác'),
      String(raw.wakeup_answer || ''),
      String(raw.movement_answer || ''),
      String(raw.silence_answer || ''),
      String(raw.event_answer || ''),
      String(raw.zoom_lesson_answer || ''),
      String(raw.gratitude_answer || ''),
      String(raw.score_answer || ''),
      String(raw.tomorrow_tasks_answer || ''),
      String(raw.date_str),
      String(raw.created_at || nowVN()),
      String(raw.updated_at || nowVN())
    );
  }
  return null;
}
async function findD1RowByEntityKey(env, entity, courseId, raw) {
  if (entity === 'settings') return env.DB.prepare('SELECT * FROM chihienbeli_settings WHERE course_id = ? AND key = ? LIMIT 1').bind(courseId, String(raw.key || '')).first();
  if (entity === 'students') return env.DB.prepare('SELECT * FROM chihienbeli_students WHERE course_id = ? AND id = ? LIMIT 1').bind(courseId, String(raw.id || '')).first();
  if (entity === 'attendance') return env.DB.prepare('SELECT * FROM chihienbeli_attendance_history WHERE course_id = ? AND student_id = ? AND date_str = ? AND time_str = ? LIMIT 1').bind(courseId, String(raw.student_id || ''), String(raw.date_str || ''), String(raw.time_str || '')).first();
  if (entity === 'homework') return env.DB.prepare('SELECT * FROM chihienbeli_homework_answers WHERE course_id = ? AND student_id = ? AND date_str = ? LIMIT 1').bind(courseId, String(raw.student_id || ''), String(raw.date_str || '')).first();
  return null;
}
function compactEntityRow(entity, row) {
  if (entity === 'settings') return { key: row.key };
  if (entity === 'students') return { id: row.id, name: row.name };
  if (entity === 'attendance') return { student_id: row.student_id, date_str: row.date_str, time_str: row.time_str };
  if (entity === 'homework') return { student_id: row.student_id, date_str: row.date_str };
  return row;
}
function diffEntity(entity, supa, d1) {
  const fieldsMap = {
    settings: ['value'],
    students: ['name', 'group_name'],
    attendance: ['is_valid'],
    homework: ['student_name', 'group_name', 'wakeup_answer', 'movement_answer', 'silence_answer', 'event_answer', 'zoom_lesson_answer', 'gratitude_answer', 'score_answer', 'tomorrow_tasks_answer']
  };
  const diffs = {};
  for (const f of fieldsMap[entity] || []) {
    const a = f === 'is_valid' ? (truthy(supa[f]) ? '1' : '0') : String(supa[f] ?? '');
    const b = f === 'is_valid' ? (truthy(d1[f]) ? '1' : '0') : String(d1[f] ?? '');
    if (a !== b) diffs[f] = { supabase: a, d1: b };
  }
  return diffs;
}
