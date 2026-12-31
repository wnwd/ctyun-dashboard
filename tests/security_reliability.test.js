#!/usr/bin/env node
'use strict';

/**
 * 安全与可靠性行为测试套件（覆盖本轮 P0/P1 审计修复）
 * 全程在独立临时目录运行，零外部网络依赖，不污染仓库 data/ 目录。
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const TMP_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'ctyun-sec-test-'));
process.env.CTYUN_DATA_DIR = TMP_DATA;
process.env.CTYUN_ADMIN_PASSWORD = 'TestStrongPassword!2026';

let passed = 0;
let failed = 0;
const asyncTests = [];

function test(name, fn) {
  try {
    const r = fn();
    if (r && typeof r.then === 'function') {
      asyncTests.push({ name, promise: r });
      return;
    }
    passed++;
    console.log(`  ok    ${name}`);
  } catch (e) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${e.stack || e.message}`);
  }
}

const Module = require('module');
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === 'ws') {
    try {
      return origLoad.apply(this, arguments);
    } catch (e) {
      return class DummyWebSocket {
        static OPEN = 1;
        on() {}
        close() {}
        terminate() {}
      };
    }
  }
  return origLoad.apply(this, arguments);
};

const serverMod = require(path.join(ROOT, 'server.js'));
const { AuthManager, hashPassword, verifyPassword } = require(path.join(ROOT, 'app/auth_manager.js'));
const CtYunEncryption = require(path.join(ROOT, 'app/ctyun_encryption.js'));
const { TaskScheduler, shouldRunCron, matchCronField } = require(path.join(ROOT, 'app/tasks/scheduler.js'));
const { SohoClient } = require(path.join(ROOT, 'app/ydpc/soho_client.js'));
const { YdpcClient } = require(path.join(ROOT, 'app/ydpc/ydpc_client.js'));
const { redactForLog } = require(path.join(ROOT, 'app/ydpc/cag_boot.js'));
const { CagMuxLink } = require(path.join(ROOT, 'app/ydpc/zte_cag_tls.js'));
const { buildQrMatrix, generateQrSvg, generateQrDataUrl } = require(path.join(ROOT, 'app/server/qr_svg.js'));
const { createCryptoStore } = require(path.join(ROOT, 'app/server/storage.js'));

console.log('\n组 A · SSRF 防护与 Webhook 校验');
test('IPv6 方括号地址与 IPv4-mapped IPv6 必须全部拦截', () => {
  const { isPrivateIpOrHost, isValidWebhookTarget } = serverMod;
  for (const host of [
    '[::1]', '::1', '[::]', '[fe80::1]', '[fe80::1%eth0]',
    '[fc00::1]', '[fd12:3456::1]', '[ff02::1]',
    '[::ffff:127.0.0.1]', '[::ffff:169.254.169.254]', '[::ffff:7f00:1]',
    '100.64.0.1', '100.100.100.200', '169.254.169.254',
    '127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '0.0.0.0', '224.0.0.1',
    'localhost', 'sub.localhost', 'printer.local'
  ]) {
    assert.strictEqual(isPrivateIpOrHost(host), true, `应当拦截私有/内网地址: ${host}`);
  }
  assert.strictEqual(isValidWebhookTarget('webhook', 'http://[::1]:8571/api/status'), false);
  assert.strictEqual(isValidWebhookTarget('webhook', 'http://[::ffff:127.0.0.1]:8571/'), false);
  assert.strictEqual(isValidWebhookTarget('webhook', 'http://100.100.100.200/latest/meta-data/'), false);
  assert.strictEqual(isValidWebhookTarget('dingtalk', 'http://127.0.0.1@oapi.dingtalk.com/robot/send@SEC123'), false, '含 userinfo 的解析差异 URL 必须拦截');
  assert.strictEqual(isValidWebhookTarget('dingtalk', 'https://oapi.dingtalk.com/robot/send?access_token=abc@SEC123456'), true);
  assert.strictEqual(isValidWebhookTarget('feishu', 'https://open.feishu.cn/open-apis/bot/v2/hook/abc@mysecret'), true);
});

console.log('\n组 B · 凭据脱敏、租户日志隔离与服务端转义');
test('sanitizeAccountForApi 必须剔除明文 password / savedLoginInfo / _smsCodeKey 并补充 hasPassword', () => {
  const { sanitizeAccountForApi } = serverMod;
  const raw = {
    id: 'acc_1', name: '测试号', user: '13800138000',
    password: 'SecretPassword123',
    savedLoginInfo: { token: 'tk', secretKey: 'sk' },
    _smsCodeKey: 'sms_k',
    enabled: true
  };
  const safe = sanitizeAccountForApi(raw);
  assert.strictEqual(safe.password, undefined);
  assert.strictEqual(safe.savedLoginInfo, undefined);
  assert.strictEqual(safe._smsCodeKey, undefined);
  assert.strictEqual(safe.hasPassword, true);
  assert.strictEqual(safe.name, '测试号');
  assert.strictEqual(sanitizeAccountForApi({ id: 'acc_2', password: '' }).hasPassword, false);
});

test('canUserSeeLog 按不可变 ownerId 隔离，普通用户改备注名不得窥探他人或系统日志', () => {
  const { canUserSeeLog } = serverMod;
  const aliceLog = { source: 'KeepAlive', message: '[共享名称] 心跳成功', accountName: '共享名称', ownerId: 'u_alice' };
  const bobSession = { userId: 'u_bob', username: 'bob', role: 'user' };
  const aliceSession = { userId: 'u_alice', username: 'alice', role: 'user' };
  const adminSession = { userId: 'u_admin', username: 'admin', role: 'admin' };

  assert.strictEqual(canUserSeeLog(bobSession, aliceLog), false, 'Bob 不得看到 Alice 的日志');
  assert.strictEqual(canUserSeeLog(aliceSession, aliceLog), true, 'Alice 可看到自己的日志');
  assert.strictEqual(canUserSeeLog(adminSession, aliceLog), true, 'Admin 可看到所有日志');
  assert.strictEqual(canUserSeeLog(null, aliceLog), false, '未登录不可见任何日志');
});

test('escapeHtmlServer 与 safeJsonForScript 防 HTML/script 注入', () => {
  const { escapeHtmlServer, safeJsonForScript } = serverMod;
  const esc = escapeHtmlServer(`<script>alert('x'&"y")</script>`);
  assert.ok(!esc.includes('<') && !esc.includes('>') && !esc.includes('"') && !esc.includes("'"));
  const js = safeJsonForScript({ payload: '</script><img onerror=alert(1)>' });
  assert.ok(!js.includes('</script>') && !js.includes('<') && !js.includes('>'));
});

console.log('\n组 C · AuthManager 安全加固（scrypt、用户名校验、改密吊销、限流）');
test('scrypt 随机盐哈希、拒绝旧单轮 SHA-256，且首次未设环境变量时生成随机强管理员密码', () => {
  const h1 = hashPassword('MyPass123');
  const h2 = hashPassword('MyPass123');
  assert.ok(h1.startsWith('scrypt$'), '新哈希必须采用 scrypt');
  assert.notStrictEqual(h1, h2, '相同密码每次必须生成独立随机盐');
  assert.strictEqual(verifyPassword('MyPass123', h1).ok, true);
  assert.strictEqual(verifyPassword('WrongPass', h1).ok, false);

  const legacyHash = crypto.createHash('sha256').update('OldPass123' + 'ctyun_salt_2026').digest('hex');
  assert.strictEqual(verifyPassword('OldPass123', legacyHash).ok, false, '已移除旧单轮 SHA-256 弱哈希回退');

  // 未设置 CTYUN_ADMIN_PASSWORD 时必须生成随机高强度密码（绝不用 admin123）
  const savedEnv = process.env.CTYUN_ADMIN_PASSWORD;
  delete process.env.CTYUN_ADMIN_PASSWORD;
  try {
    const freshCfg = { config: { users: [], settings: {}, accounts: [] }, saveConfig: () => {} };
    const freshAm = new AuthManager(freshCfg);
    assert.ok(freshAm.generatedAdminPassword && freshAm.generatedAdminPassword.length >= 16);
    assert.notStrictEqual(freshAm.generatedAdminPassword, 'admin123');
    assert.strictEqual(freshAm.login('admin', 'admin123', false).success, false, '禁止默认弱密码 admin123');
    assert.strictEqual(freshAm.login('admin', freshAm.generatedAdminPassword, false).success, true);
  } finally {
    if (savedEnv !== undefined) process.env.CTYUN_ADMIN_PASSWORD = savedEnv;
  }
});

test('本地纯 JS QR SVG 生成器与前端无第三方二维码外发 + CTYUN_MASTER_KEY 格式校验', () => {
  const sampleUrl = 'https://pc.ctyun.cn/login/qr?qrCodeId=' + 'a'.repeat(110);
  const mat = buildQrMatrix(sampleUrl);
  assert.ok(mat.version >= 1 && mat.version <= 14);
  assert.strictEqual(mat.matrix[0][0], 1);
  assert.strictEqual(mat.matrix[mat.size - 8][8], 1);
  const svg = generateQrSvg(sampleUrl);
  assert.ok(svg.startsWith('<svg ') && svg.endsWith('</svg>'));
  assert.ok(generateQrDataUrl(sampleUrl).startsWith('data:image/svg+xml;base64,'));

  const appJs = fs.readFileSync(path.join(ROOT, 'app/static/app.js'), 'utf8');
  assert.ok(!appJs.includes('api.qrserver.com'), '前端不得再把实时登录 qrUrl 外发至 api.qrserver.com');

  const serverJs = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  assert.ok(!/parsedUrl\.searchParams\.get\('token'\)/.test(serverJs), 'getSessionFromReq 不得再接受 URL ?token= 鉴权');

  const prevKey = process.env.CTYUN_MASTER_KEY;
  process.env.CTYUN_MASTER_KEY = 'invalid_short_key';
  try {
    assert.throws(() => createCryptoStore({ dataDir: TMP_DATA }), /CTYUN_MASTER_KEY/);
  } finally {
    if (prevKey === undefined) delete process.env.CTYUN_MASTER_KEY;
    else process.env.CTYUN_MASTER_KEY = prevKey;
  }
});

test('注册拦截 XSS 用户名、支持 remember 持久会话、改密吊销其它会话、配额支持 0、防爆破限流', () => {
  let stored = null;
  const cfg = {
    config: { users: [{ id: 'u_admin', username: 'admin', passwordHash: hashPassword('AdminPass1'), role: 'admin', maxQuota: 999 }], settings: { allowRegistration: true, defaultQuota: 2 }, accounts: [] },
    saveConfig: () => {},
    sessionStore: { load: () => stored, save: (o) => { stored = o; } }
  };
  const am = new AuthManager(cfg);

  assert.strictEqual(am.register(`evil');alert(1)//`, 'Pass12345').success, false, '必须拦截含引号/括号的 XSS 用户名');
  assert.strictEqual(am.register(`<script>x</script>`, 'Pass12345').success, false, '必须拦截含尖括号的用户名');
  assert.strictEqual(am.register('合法用户_01', '123').success, false, '必须拦截短密码');

  const reg = am.register('合法用户_01', 'GoodPass123', true);
  assert.strictEqual(reg.success, true);
  assert.ok(stored && stored[reg.token], '注册勾选 remember=true 必须落盘会话');

  // 第二个会话
  const l2 = am.login('合法用户_01', 'GoodPass123', true);
  assert.strictEqual(l2.success, true);
  assert.ok(am.verifySession(reg.token) && am.verifySession(l2.token));

  // 修改密码并保留 l2.token，必须吊销 reg.token
  am.updateUserPassword(reg.user.id, 'NewPass456', l2.token);
  assert.strictEqual(am.verifySession(reg.token), null, '改密后其它设备会话必须立即失效');
  assert.ok(am.verifySession(l2.token), '当前保留会话应有效');

  // 配额设为 0 不得回退为 2
  am.updateUserQuota(reg.user.id, 0);
  assert.strictEqual(am.getUserById(reg.user.id).maxQuota, 0);

  // 登录爆破限流
  for (let i = 0; i < 10; i++) {
    const r = am.login('合法用户_01', 'wrong_pwd_' + i, false);
    assert.strictEqual(r.success, false);
  }
  const blocked = am.login('合法用户_01', 'NewPass456', false);
  assert.strictEqual(blocked.success, false);
  assert.ok(blocked.error.includes('失败次数过多'), `超过阈值必须触发限流，实际: ${blocked.error}`);
});

console.log('\n组 D · 加密边界、YDPc 驱动与调度器可靠性');
test('CtYunEncryption 对截断或全零模数报文抛受控异常', () => {
  const enc = new CtYunEncryption();
  assert.throws(() => enc.execute(Buffer.alloc(10)), /Invalid REDQ/);
  assert.throws(() => enc.execute(Buffer.alloc(200, 0)), /Invalid RSA/);
});

test('cag_boot.redactForLog 对 JSON 字符串同样生效', () => {
  const out = redactForLog(JSON.stringify({ username: 'u1', accessToken: 'SECRET_TOKEN_XYZ', password: 'pw', ok: true }));
  assert.ok(!out.includes('SECRET_TOKEN_XYZ'), 'accessToken 必须被脱敏');
  assert.ok(!out.includes('"pw"'), 'password 必须被脱敏');
  assert.ok(out.includes('<redacted'));
});

test('zte_cag_tls.CagMuxLink._pushPayload 对无人消费的子通道限幅，防 OOM', () => {
  const link = new CagMuxLink({ writeFrame: () => {} }, 5);
  const big = Buffer.alloc(600 * 1024, 0x41);
  for (let i = 0; i < 10; i++) link._pushPayload(big);
  assert.ok(link._rbuf.length <= 2 * 1024 * 1024, `未消费子通道缓冲应受限于 2MB，实际 ${link._rbuf.length}`);
});

test('YdpcClient.stopDataPlaneTask 支持数字 userServiceId 且 verifyKeepAliveEffect 不再抛 originCn ReferenceError', async () => {
  const acc = { id: 'yd_1', platform: 'ydpc', name: '测试爱家', user: '13900001111', vms: [{ userServiceId: 12345, vmStatus: '运行中', vmStatusCode: 1 }] };
  const client = new YdpcClient(acc, { appendLog: () => {}, saveConfig: () => {} });
  client.dataPlaneTasks.set('12345', { running: true, stopFlag: false, socket: null });
  client.stopDataPlaneTask(12345, '测试爱家');
  assert.strictEqual(client.dataPlaneTasks.has('12345'), false, '数字 userServiceId 必须正确清理字符串键');

  client.sohoClient.listCloudPcs = async () => acc.vms;
  const rep = await client.verifyKeepAliveEffect(1, 1, { origin: 'auto' });
  assert.strictEqual(rep.ok, true, `核验应通过，实际 errors=${JSON.stringify(rep.errors)}`);
  assert.strictEqual(rep.errors.length, 0);
});

test('SohoClient.heartbeat 非 2000 响应码必须抛错，不再误报绿色成功', async () => {
  const soho = new SohoClient('13900001111', 'pwd');
  soho.fetchApi = async () => ({ code: 5000, msg: '服务端拒绝' });
  await assert.rejects(() => soho.heartbeat(12345), /code=5000/);
});

test('Scheduler 畸形 executeTime 不产生 NaN；Cron 支持 5/15、周日 7 与 DOM/DOW OR；完成态跳过 ydpc/ecloud', async () => {
  const sched = new TaskScheduler({
    getAccounts: () => [
      { id: 'ct1', platform: 'ctyun', name: '天翼1', enabled: true, features: { autoSign: true, aiChat: false, cloudHang: false } },
      { id: 'yd1', platform: 'ydpc', name: '爱家1', enabled: true, features: { keepAlive: true } },
      { id: 'ec1', platform: 'ecloud', name: '公众1', enabled: true, features: { keepAlive: true } }
    ],
    getSettings: () => ({ cron: { executeTime: 'abc, 25:99, 12:30, 01:05' } }),
    getClient: (acc) => ({
      workerRunning: true,
      wsAlive: true,
      resolveTask: (t) => ({ enabled: t === 'keepAlive' || (acc.platform === 'ctyun' && t === 'sign') }),
      refreshOfficialTasks: async () => ({ ok: true }),
      metrics: {
        officialTasks: acc.platform === 'ctyun'
          ? [{ name: '登录AI云电脑', status: 2, current: 1, total: 1 }]
          : []
      }
    }),
    appendLog: () => {},
    sendNotification: () => {},
    saveConfig: () => {}
  });

  assert.deepStrictEqual(sched.getTargetTimes(), ['01:05', '12:30'], '非法时间必须被过滤且合法时间按序排列');

  // Cron 边界测试
  assert.strictEqual(matchCronField('5/15', 20, { max: 59 }), true);
  assert.strictEqual(matchCronField('5/15', 4, { max: 59 }), false);
  assert.strictEqual(matchCronField('7', 0, { max: 7, isDow: true }), true, '周日 7 必须匹配 0');
  assert.strictEqual(matchCronField('22-2', 1, { max: 23 }), true, '跨零区间 22-2 必须匹配 1 点');
  const fakeSun = { getMinutes: () => 0, getHours: () => 8, getDate: () => 15, getMonth: () => 0, getDay: () => 0 };
  assert.strictEqual(shouldRunCron('0 8 1 * 0', fakeSun), true, 'DOM=1 与 DOW=0 同时受限时应按 OR 匹配周日');

  await sched.runAllAccounts('manual');
  assert.ok(sched.lastCompletedDate, '存在 ydpc/ecloud 账号时，天翼云任务全部达成后必须正常标记 lastCompletedDate');
});

console.log('\n组 E · ECloud Python 侧车多账号 sessions.json 与 rate_limit 合并保护');
test('多账号侧车合并落盘 sessions.json 不互删且权限收敛为 0600，login_rate_limit 跨进程可见', () => {
  const pyBin = process.env.ECLOUD_PYTHON || 'python3';
  const probe = spawnSync(pyBin, ['--version'], { encoding: 'utf8' });
  if (probe.status !== 0) {
    console.log('        (跳过：本机无 python3)');
    return;
  }
  const pyDir = path.join(ROOT, 'app/ecloud_engine');
  const sessFile = path.join(TMP_DATA, 'multi_sessions.json');
  const rlFile = path.join(TMP_DATA, 'multi_rl.json');

  const script = `
import json, os, sys, stat
sys.path.insert(0, ${JSON.stringify(pyDir)})
os.environ['ECLOUD_SESSION_FILE'] = ${JSON.stringify(sessFile)}
os.environ['ECLOUD_LOGIN_RATE_LIMIT_FILE'] = ${JSON.stringify(rlFile)}
import sidecar, login_rate_limit

# 进程 A 写入 sid_a
sidecar._SESSIONS.clear()
sidecar._SESSIONS['sid_a'] = {'username': 'userA', 'deviceUid': 'dA', 'mobile': '13800000001', 'accessToken': 'tokA'}
sidecar._persist_sessions()

# 模拟另一独立进程 B（内存只有 sid_b）写入 sid_b
sidecar._SESSIONS.clear()
sidecar._SESSIONS['sid_b'] = {'username': 'userB', 'deviceUid': 'dB', 'mobile': '13800000002', 'accessToken': 'tokB'}
sidecar._persist_sessions()

disk = json.loads(open(${JSON.stringify(sessFile)}, encoding='utf-8').read())
assert 'sid_a' in disk and 'sid_b' in disk, f'多账号会话被覆盖: {disk}'

# 进程 B 登出 sid_b 仅删 sid_b，保留 sid_a
sidecar._SESSIONS.pop('sid_b', None)
sidecar._persist_sessions(removed_sid='sid_b')
disk2 = json.loads(open(${JSON.stringify(sessFile)}, encoding='utf-8').read())
assert 'sid_a' in disk2 and 'sid_b' not in disk2, f'登出误删其它账号: {disk2}'

if os.name != 'nt':
    mode = stat.S_IMODE(os.stat(${JSON.stringify(sessFile)}).st_mode)
    assert mode == 0o600, f'sessions.json 权限应为 0600，实际 {oct(mode)}'

# 限流跨进程重读验证
login_rate_limit.record_attempt('userX')
login_rate_limit._state.clear()
st = login_rate_limit.status('userX')
assert st['count'] == 1, f'限流未跨进程重读: {st}'
print('PY_OK')
`;
  const r = spawnSync(pyBin, ['-c', script], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, `Python 侧车持久性验证失败:\nstdout=${r.stdout}\nstderr=${r.stderr}`);
  assert.ok(r.stdout.includes('PY_OK'));
});

(async () => {
  for (const t of asyncTests) {
    try {
      await t.promise;
      passed++;
      console.log(`  ok    ${t.name}`);
    } catch (e) {
      failed++;
      console.error(`  FAIL  ${t.name}`);
      console.error(`        ${e.stack || e.message}`);
    }
  }

  try { fs.rmSync(TMP_DATA, { recursive: true, force: true }); } catch (e) {}

  console.log('\n================================================================');
  console.log(`安全与可靠性测试完成：通过 ${passed} 项，失败 ${failed} 项`);
  console.log('================================================================');
  process.exit(failed > 0 ? 1 : 0);
})();
