#!/usr/bin/env node
'use strict';

/**
 * 静态语法检查：对参与运行的核心 JS 文件执行 `node --check`。
 * 为什么独立成脚本：不依赖 shell 的 && 连接与平台差异，Windows/Linux 行为一致，
 * 可直接被 CI 与本地 `npm run check` 复用。
 */

const { spawnSync } = require('child_process');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');

const FILES = [
  'server.js',
  'app/server/security.js',
  'app/server/storage.js',
  'app/server/notifier.js',
  'app/server/ctyun_client.js',
  'app/server/qr_svg.js',
  'app/auth_manager.js',
  'app/ctyun_encryption.js',
  'app/persist_log.js',
  'app/tasks/native_tasks.js',
  'app/tasks/scheduler.js',
  'app/ydpc/soho_client.js',
  'app/ydpc/cag_client.js',
  'app/ydpc/mqtt_client.js',
  'app/ydpc/ydpc_client.js',
  'app/ydpc/product_route.js',
  'app/ydpc/cag_boot.js',
  'app/ydpc/zte_cag_raw.js',
  'app/ydpc/zte_cag_tls.js',
  'app/ydpc/scg_keepalive.js',
  'app/ecloud/ecloud_engine.js',
  'app/ecloud/ecloud_client.js',
  'app/static/app.js',
];

const PY_FILES = [
  'app/ecloud_engine/config.py',
  'app/ecloud_engine/desktop_list.py',
  'app/ecloud_engine/desktop_session.py',
  'app/ecloud_engine/device.py',
  'app/ecloud_engine/ecloud_client.py',
  'app/ecloud_engine/keepalive.py',
  'app/ecloud_engine/login.py',
  'app/ecloud_engine/login_rate_limit.py',
  'app/ecloud_engine/sidecar.py',
];

let failed = 0;

// 【自检】关键运行时文件必须留在清单里 —— 防止重构时被误删，导致语法闸门"看不见"它。
// 教训：变异验证曾因清单漂移而退化成假 PASS（见 tests/mutation_check.js 的 2026-09-23 修复）。
const REQUIRED = [
  'server.js',
  'app/ydpc/product_route.js',
  'app/ydpc/zte_cag_tls.js',
  'app/ydpc/scg_keepalive.js',
  'app/ecloud/ecloud_engine.js',
  'app/ecloud/ecloud_client.js',
];
for (const f of REQUIRED) {
  if (!FILES.includes(f)) {
    console.error(`语法闸门自检失败：关键文件未登记进 FILES —— ${f}`);
    process.exit(1);
  }
}

for (const f of FILES) {
  const abs = path.join(ROOT, f);
  const r = spawnSync(process.execPath, ['--check', abs], { encoding: 'utf8' });
  if (r.status === 0) {
    console.log(`  ok    ${f}`);
  } else {
    failed++;
    console.error(`  FAIL  ${f}`);
    console.error((r.stderr || r.stdout || '').trim());
  }
}

// 若本机存在 python3，同步校验移动公众侧车所有 .py 文件语法
const pyBin = process.env.ECLOUD_PYTHON || 'python3';
const pyProbe = spawnSync(pyBin, ['--version'], { encoding: 'utf8' });
let pyChecked = 0;
if (pyProbe.status === 0) {
  for (const pf of PY_FILES) {
    const abs = path.join(ROOT, pf);
    const r = spawnSync(pyBin, ['-m', 'py_compile', abs], { encoding: 'utf8' });
    if (r.status === 0) {
      pyChecked++;
      console.log(`  ok    ${pf}`);
    } else {
      failed++;
      console.error(`  FAIL  ${pf}`);
      console.error((r.stderr || r.stdout || '').trim());
    }
  }
}

if (failed > 0) {
  console.error(`\n语法检查未通过：${failed} 个文件存在语法错误。`);
  process.exit(1);
}

console.log(`\n语法检查通过：${FILES.length} 个 JS 文件${pyChecked ? ` + ${pyChecked} 个 Python 文件` : ''}全部正常。`);
