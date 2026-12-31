const crypto = require('crypto');

const LEGACY_SALT = 'ctyun_salt_2026';
const USERNAME_PATTERN = /^[\u4e00-\u9fa5A-Za-z0-9_.-]{2,32}$/;
const LOGIN_FAIL_WINDOW_MS = 5 * 60 * 1000;
const LOGIN_FAIL_MAX = 10;
const MAX_SESSIONS_PER_USER = 20;

function legacySha256(password, salt = LEGACY_SALT) {
  return crypto.createHash('sha256').update(String(password) + salt).digest('hex');
}

function hashPassword(password, salt) {
  const pwd = String(password || '');
  const saltHex = (typeof salt === 'string' && salt.length >= 16)
    ? salt
    : crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(pwd, saltHex, 32).toString('hex');
  return `scrypt$${saltHex}$${derived}`;
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  if (aHex.length !== bHex.length || aHex.length === 0) return false;
  try {
    const a = Buffer.from(aHex, 'hex');
    const b = Buffer.from(bHex, 'hex');
    if (a.length !== b.length || a.length === 0) return false;
    return crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string' || !storedHash) {
    return { ok: false, needsUpgrade: false };
  }
  if (storedHash.startsWith('scrypt$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 3) return { ok: false, needsUpgrade: false };
    const [, saltHex, expectedHex] = parts;
    const actualHex = crypto.scryptSync(password, saltHex, 32).toString('hex');
    return { ok: timingSafeHexEqual(actualHex, expectedHex), needsUpgrade: false };
  }
  // 兼容历史单轮 SHA-256 哈希，命中后在登录流程中自动平滑升级为 scrypt
  const legacyHex = legacySha256(password);
  const ok = timingSafeHexEqual(legacyHex, storedHash);
  return { ok, needsUpgrade: ok };
}

class AuthManager {
  constructor(configManager) {
    this.configManager = configManager;
    // 【2026-09-28】免登录会话持久化：会话表原先是纯内存 Map，容器一重启全部丢失 ——
    // 用户勾了"30 天内免登录"也必须重新登录，这是本次报障的根因。
    // sessionStore = { load(): object|null, save(obj): void }，由 server.js 注入（data/auth_sessions.json）。
    this.sessionStore = configManager.sessionStore || null;
    this.sessions = new Map(); // token -> { userId, username, role, expiresAt, remember }
    this._loginFailures = new Map(); // key -> { count, resetAt }
    this.initAdminUser();
    this.restoreSessions();
  }

  _checkLoginRateLimit(key) {
    const now = Date.now();
    const rec = this._loginFailures.get(key);
    if (!rec) return { blocked: false };
    if (now >= rec.resetAt) {
      this._loginFailures.delete(key);
      return { blocked: false };
    }
    if (rec.count >= LOGIN_FAIL_MAX) {
      const waitSec = Math.max(1, Math.ceil((rec.resetAt - now) / 1000));
      return { blocked: true, waitSec };
    }
    return { blocked: false };
  }

  _recordLoginFailure(key) {
    const now = Date.now();
    const rec = this._loginFailures.get(key);
    if (!rec || now >= rec.resetAt) {
      this._loginFailures.set(key, { count: 1, resetAt: now + LOGIN_FAIL_WINDOW_MS });
    } else {
      rec.count += 1;
    }
    if (this._loginFailures.size > 1000) {
      for (const [k, v] of this._loginFailures.entries()) {
        if (now >= v.resetAt) this._loginFailures.delete(k);
      }
    }
  }

  pruneExpiredSessions() {
    const now = Date.now();
    let changed = false;
    for (const [token, s] of this.sessions.entries()) {
      if (!s || now > s.expiresAt) {
        this.sessions.delete(token);
        if (s && s.remember) changed = true;
      }
    }
    if (changed) this._persistSessions();
  }

  /**
   * 从磁盘恢复"免登录"会话（仅 remember=true 的会持久化；过期即丢弃）。
   * 恢复的会话角色/quota 由 verifySession 每次从用户表动态同步，这里只存最小字段。
   */
  restoreSessions() {
    if (!this.sessionStore) return;
    const data = this.sessionStore.load();
    if (!data || typeof data !== 'object') return;
    let restored = 0;
    for (const [token, s] of Object.entries(data)) {
      if (!s || !s.userId || !s.expiresAt) continue;
      if (Date.now() > s.expiresAt) continue; // 过期不恢复（30 天窗口到期）
      this.sessions.set(token, {
        userId: s.userId,
        username: s.username || '',
        role: '',
        maxQuota: 2,
        remember: true,
        createdAt: s.createdAt || 0,
        expiresAt: s.expiresAt,
      });
      restored++;
    }
    if (restored > 0) console.log(`[Auth] 已从磁盘恢复 ${restored} 个免登录会话（30 天窗口内）`);
  }

  /** 把 remember=true 的会话写盘（非免登录会话绝不落盘，避免公共电脑被持久化）。 */
  _persistSessions() {
    if (!this.sessionStore) return;
    const out = {};
    for (const [token, s] of this.sessions.entries()) {
      if (!s.remember) continue;
      out[token] = {
        userId: s.userId,
        username: s.username,
        createdAt: s.createdAt || 0,
        expiresAt: s.expiresAt,
      };
    }
    this.sessionStore.save(out);
  }

  /** 登出 / 管理员清理：显式销毁会话（含落盘记录）。 */
  destroySession(token) {
    if (token && this.sessions.delete(token)) this._persistSessions();
  }

  createSession(user, remember = false) {
    this.pruneExpiredSessions();
    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const session = {
      userId: user.id,
      username: user.username,
      role: user.role,
      maxQuota: user.maxQuota || 2,
      remember: !!remember, // 勾选"30 天内免登录"才落盘
      createdAt: now,
      expiresAt: now + (remember ? 30 * 24 * 3600 * 1000 : 24 * 3600 * 1000)
    };
    this.sessions.set(token, session);
    // 限制单用户活跃会话数，防止无限堆积
    const userTokens = [];
    for (const [t, s] of this.sessions.entries()) {
      if (s.userId === user.id) userTokens.push([t, s.createdAt || 0]);
    }
    if (userTokens.length > MAX_SESSIONS_PER_USER) {
      userTokens.sort((a, b) => a[1] - b[1]);
      for (const [oldT] of userTokens.slice(0, userTokens.length - MAX_SESSIONS_PER_USER)) {
        this.sessions.delete(oldT);
      }
    }
    if (session.remember) this._persistSessions();
    return token;
  }

  verifySession(token) {
    if (!token) return null;
    const session = this.sessions.get(token);
    if (!session) return null;
    if (Date.now() > session.expiresAt) {
      this.sessions.delete(token);
      this._persistSessions(); // 过期即清盘（否则磁盘会堆积死会话）
      return null;
    }
    // 动态同步最新用户的 maxQuota、role 和 avatar；
    // 用户已被删除 ⇒ 会话必须失效（否则残留会话还能以旧身份访问）。
    const user = this.getUserById(session.userId);
    if (user) {
      session.role = user.role;
      session.maxQuota = user.maxQuota;
      session.avatar = user.avatar || '';
    } else {
      this.sessions.delete(token);
      this._persistSessions();
      return null;
    }
    return session;
  }

  login(username, password, remember = false, clientKey = '') {
    const cleanUser = typeof username === 'string' ? username.trim() : '';
    const rawPwd = typeof password === 'string' ? password : '';
    if (!cleanUser || !rawPwd) {
      return { success: false, error: '用户名和密码不能为空' };
    }

    const rateKey = `${cleanUser}|${clientKey || 'global'}`;
    const rl = this._checkLoginRateLimit(rateKey);
    if (rl.blocked) {
      return { success: false, error: `登录失败次数过多，请 ${rl.waitSec} 秒后重试` };
    }

    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.username === cleanUser);
    if (!user) {
      this._recordLoginFailure(rateKey);
      return { success: false, error: '用户名或密码错误' };
    }

    const check = verifyPassword(rawPwd, user.passwordHash);
    if (!check.ok) {
      this._recordLoginFailure(rateKey);
      return { success: false, error: '用户名或密码错误' };
    }

    this._loginFailures.delete(rateKey);
    if (check.needsUpgrade) {
      user.passwordHash = hashPassword(rawPwd);
      this.configManager.saveConfig();
    }

    const token = this.createSession(user, remember);
    return {
      success: true,
      token,
      remember: !!remember,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        maxQuota: user.maxQuota,
        avatar: user.avatar || ''
      }
    };
  }

  initAdminUser() {
    const cfg = this.configManager.config;
    if (!cfg.users) cfg.users = [];

    // 按角色判定而非用户名字面量：只要系统中已存在任意管理员（含被改名的），
    // 一律不再注入默认账号，避免管理员改名/删除后被凭空重建。
    // 仅在系统完全没有管理员时（全新部署或误删全部管理员的兜底防锁死）才创建默认 admin。
    const hasAnyAdmin = cfg.users.some(u => u.role === 'admin');
    if (hasAnyAdmin) return;

    const initialPwd = (process.env.CTYUN_ADMIN_PASSWORD || '').trim() || 'admin123';
    if (initialPwd === 'admin123') {
      console.warn('⚠️ [安全提示] 正在使用默认管理员初始密码 admin123，请首次登录后立即修改，或通过环境变量 CTYUN_ADMIN_PASSWORD 指定强密码！');
    }

    const admin = {
      id: 'u_admin',
      username: 'admin',
      passwordHash: hashPassword(initialPwd),
      role: 'admin',
      maxQuota: 999,
      createdAt: new Date().toISOString()
    };
    cfg.users.push(admin);
    this.configManager.saveConfig();
  }

  register(username, password, remember = false) {
    const cfg = this.configManager.config;
    // 默认不开放注册，必须由管理员在后台系统设置中开启
    if (cfg.settings?.allowRegistration !== true) {
      return { success: false, error: '管理员未开放新用户自行注册功能，请联系管理员！' };
    }

    if (!cfg.users) cfg.users = [];

    const cleanUser = typeof username === 'string' ? username.trim() : '';
    const rawPwd = typeof password === 'string' ? password : '';
    if (!cleanUser || !rawPwd) {
      return { success: false, error: '用户名和密码不能为空' };
    }
    if (!USERNAME_PATTERN.test(cleanUser)) {
      return { success: false, error: '用户名须为 2~32 位中英文、数字或 _ . - 字符' };
    }
    if (rawPwd.length < 5) {
      return { success: false, error: '密码长度至少为 5 位' };
    }

    if (cfg.users.some(u => u.username === cleanUser)) {
      return { success: false, error: '该用户名已被注册，请直接登录' };
    }

    const defaultQuota = cfg.settings?.defaultQuota || 2;
    const newUser = {
      id: 'u_' + crypto.randomUUID().substring(0, 8),
      username: cleanUser,
      passwordHash: hashPassword(rawPwd),
      role: 'user',
      maxQuota: defaultQuota,
      avatar: '',
      createdAt: new Date().toISOString()
    };

    cfg.users.push(newUser);
    this.configManager.saveConfig();

    const token = this.createSession(newUser, remember);
    return {
      success: true,
      token,
      remember: !!remember,
      user: {
        id: newUser.id,
        username: newUser.username,
        role: newUser.role,
        maxQuota: newUser.maxQuota,
        avatar: newUser.avatar || ''
      }
    };
  }

  getUserById(userId) {
    const cfg = this.configManager.config;
    return (cfg.users || []).find(u => u.id === userId);
  }

  getUserNotify(userId) {
    const user = this.getUserById(userId);
    return user?.notify || null;
  }

  updateUserNotify(userId, notifyConfig) {
    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.id === userId);
    if (!user) return false;
    user.notify = {
      enabled: !!notifyConfig?.enabled,
      channel: notifyConfig?.channel || 'webhook',
      webhookUrl: String(notifyConfig?.webhookUrl || '').trim(),
      secret: String(notifyConfig?.secret || '').trim(),
      customTitleTemplate: String(notifyConfig?.customTitleTemplate || '').trim(),
      customContentTemplate: String(notifyConfig?.customContentTemplate || '').trim()
    };
    this.configManager.saveConfig();
    return true;
  }

  getUsers() {
    const cfg = this.configManager.config;
    return (cfg.users || []).map(u => {
      const accountsCount = (cfg.accounts || []).filter(a => a.ownerId === u.id).length;
      return {
        id: u.id,
        username: u.username,
        role: u.role,
        maxQuota: u.maxQuota || 2,
        accountsCount,
        createdAt: u.createdAt
      };
    });
  }

  updateUserQuota(userId, maxQuota) {
    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.id === userId);
    if (!user) return false;
    const parsed = parseInt(maxQuota, 10);
    user.maxQuota = Number.isFinite(parsed) && parsed >= 0 ? parsed : 2;
    this.configManager.saveConfig();
    return true;
  }

  verifyUserPassword(userId, password) {
    const user = this.getUserById(userId);
    if (!user) return false;
    return verifyPassword(password, user.passwordHash).ok;
  }

  revokeUserSessions(userId, keepToken = null) {
    let changed = false;
    for (const [token, s] of this.sessions.entries()) {
      if (s.userId === userId && token !== keepToken) {
        this.sessions.delete(token);
        if (s.remember) changed = true;
      }
    }
    if (changed) this._persistSessions();
  }

  updateUserPassword(userId, newPassword, keepToken = null) {
    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.id === userId);
    if (!user || typeof newPassword !== 'string' || !newPassword) return false;
    user.passwordHash = hashPassword(newPassword);
    this.revokeUserSessions(userId, keepToken);
    this.configManager.saveConfig();
    return true;
  }

  updateUserAvatar(userId, avatar) {
    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.id === userId);
    if (!user) return false;
    user.avatar = String(avatar || '').trim();
    // 同步活跃会话
    for (const [token, s] of this.sessions.entries()) {
      if (s.userId === userId) s.avatar = user.avatar;
    }
    this.configManager.saveConfig();
    return true;
  }

  updateAdminUsername(oldUsername, newUsername) {
    const cfg = this.configManager.config;
    const cleanNew = typeof newUsername === 'string' ? newUsername.trim() : '';
    if (!cleanNew) return { success: false, error: '新管理员用户名不能为空' };
    if (!USERNAME_PATTERN.test(cleanNew)) {
      return { success: false, error: '用户名须为 2~32 位中英文、数字或 _ . - 字符' };
    }
    if (cfg.users.some(u => u.username === cleanNew && u.username !== oldUsername)) {
      return { success: false, error: '该用户名已被其他账号占用' };
    }

    const admin = (cfg.users || []).find(u => u.username === oldUsername && u.role === 'admin');
    if (!admin) return { success: false, error: '管理员账号不存在' };

    admin.username = cleanNew;
    // 同步更新当前会话里的 username
    for (const [token, s] of this.sessions.entries()) {
      if (s.userId === admin.id) s.username = cleanNew;
    }
    this.configManager.saveConfig();
    return { success: true, newUsername: cleanNew };
  }

  deleteUser(userId) {
    const cfg = this.configManager.config;
    const user = (cfg.users || []).find(u => u.id === userId);
    if (!user || user.role === 'admin') return false;
    cfg.users = cfg.users.filter(u => u.id !== userId);
    // 同时清理该用户的会话（含落盘的免登录会话 —— 否则重启后残魂复活）
    for (const [token, s] of this.sessions.entries()) {
      if (s.userId === userId) this.sessions.delete(token);
    }
    this._persistSessions();
    this.configManager.saveConfig();
    return true;
  }
}

module.exports = { AuthManager, hashPassword, verifyPassword, USERNAME_PATTERN };
