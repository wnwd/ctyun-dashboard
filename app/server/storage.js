'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// 双平台通用原子文件写入函数 (防断电/防崩溃截断：先写临时文件再原子重命名替换)
function atomicWriteFileSync(filePath, content, encoding = 'utf8', mode = undefined) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.tmp.${Date.now()}.${Math.random().toString(36).slice(2, 7)}`);
  const opts = mode ? { encoding, mode } : { encoding };
  fs.writeFileSync(tmpPath, content, opts);
  try {
    if (mode) {
      try { fs.chmodSync(tmpPath, mode); } catch (e) {}
    }
    try {
      fs.renameSync(tmpPath, filePath);
    } catch (renameErr) {
      // Windows 平台在文件占用瞬间 renameSync 可能抛 EPERM，回退为 copyFileSync 替换后清理临时文件
      fs.copyFileSync(tmpPath, filePath);
      if (mode) {
        try { fs.chmodSync(filePath, mode); } catch (e) {}
      }
      try { fs.unlinkSync(tmpPath); } catch (e) {}
    }
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch (e) {}
    throw err;
  }
}

function createCryptoStore({ dataDir }) {
  const masterKeyFile = path.join(dataDir, '.master.key');
  const masterKeyBakFile = path.join(dataDir, '.master.key.bak');

  function getOrCreateMasterKey() {
    // 0. 支持通过环境变量 CTYUN_MASTER_KEY 外置 32 字节（64 hex）主密钥，实现密钥与密文分离
    const envHex = (process.env.CTYUN_MASTER_KEY || '').trim();
    if (envHex) {
      if (!/^[0-9a-fA-F]{64}$/.test(envHex)) {
        throw new Error('环境变量 CTYUN_MASTER_KEY 格式非法：必须是 64 位十六进制字符（32 字节）');
      }
      return Buffer.from(envHex, 'hex');
    }

    // 1. 优先从主密钥文件读取
    if (fs.existsSync(masterKeyFile)) {
      try {
        const raw = fs.readFileSync(masterKeyFile, 'utf8').trim();
        if (/^[0-9a-fA-F]{64}$/.test(raw)) {
          try { atomicWriteFileSync(masterKeyBakFile, raw, 'utf8', 0o600); } catch (e) {}
          return Buffer.from(raw, 'hex');
        }
      } catch (e) {}
    }

    // 2. 主密钥损坏或丢失时，自动从备份密钥恢复
    if (fs.existsSync(masterKeyBakFile)) {
      try {
        const raw = fs.readFileSync(masterKeyBakFile, 'utf8').trim();
        if (/^[0-9a-fA-F]{64}$/.test(raw)) {
          try { atomicWriteFileSync(masterKeyFile, raw, 'utf8', 0o600); } catch (e) {}
          console.log('🛡️ [安全自愈] 主密钥文件异常，已成功从备份密钥 (.master.key.bak) 恢复！');
          return Buffer.from(raw, 'hex');
        }
      } catch (e) {}
    }

    // 3. 首次全新初始化：生成 32 字节主密钥并双写持久化（写盘失败必须快速失败，绝不用临时内存密钥加密导致重启后永久丢失）
    const newKey = crypto.randomBytes(32);
    const hexKey = newKey.toString('hex');
    atomicWriteFileSync(masterKeyFile, hexKey, 'utf8', 0o600);
    try { atomicWriteFileSync(masterKeyBakFile, hexKey, 'utf8', 0o600); } catch (e) {}
    return newKey;
  }

  const masterKey = getOrCreateMasterKey();

  function encryptPassword(plainText) {
    if (!plainText || typeof plainText !== 'string') return '';
    if (plainText.startsWith('ENC:')) return plainText;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
    let enc = cipher.update(plainText, 'utf8', 'hex');
    enc += cipher.final('hex');
    const authTag = cipher.getAuthTag().toString('hex');
    return 'ENC:' + iv.toString('hex') + ':' + authTag + ':' + enc;
  }

  function decryptPassword(cipherText) {
    if (!cipherText || typeof cipherText !== 'string') return '';
    if (!cipherText.startsWith('ENC:')) return cipherText;
    try {
      const parts = cipherText.split(':');
      if (parts.length !== 4) return cipherText;
      const iv = Buffer.from(parts[1], 'hex');
      const authTag = Buffer.from(parts[2], 'hex');
      const encrypted = parts[3];
      const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, iv);
      decipher.setAuthTag(authTag);
      let dec = decipher.update(encrypted, 'hex', 'utf8');
      dec += decipher.final('utf8');
      return dec;
    } catch (e) {
      return cipherText;
    }
  }

  return { masterKey, encryptPassword, decryptPassword };
}

function createConfigStore({ dataDir, port, cryptoStore }) {
  const configFile = path.join(dataDir, 'app_config.json');
  const accountsJsonFile = path.join(dataDir, 'accounts.json');
  const { encryptPassword, decryptPassword } = cryptoStore;

  function getDefaultConfig() {
    return {
      version: '1.0.0',
      settings: {
        webPort: port,
        keepAliveSeconds: 60,
        pulseIntervalSeconds: 30,
        allowRegistration: false,
        defaultQuota: 2,
        cron: {
          executeTime: '01:20',
          enableSubCron: false,
          signCron: '0 2 * * *',
          aiChatCron: '0 3,20 * * *',
          cloudHangCron: '0 4,6 * * *',
          redeemCron: '0 7 * * *'
        },
        notify: {
          enabled: false,
          channel: 'webhook',
          webhookUrl: ''
        },
        systemTitle: '天翼云/移动云电脑保活签到中心',
        systemSubtitle: '多账号长连接保活守护 · 多运营商支持 · 每日签到打卡 · 智能挂机'
      },
      users: [],
      accounts: []
    };
  }

  function saveConfig(cfg) {
    try {
      const diskClone = JSON.parse(JSON.stringify(cfg));
      if (Array.isArray(diskClone.accounts)) {
        for (const a of diskClone.accounts) {
          if (a.password) a.password = encryptPassword(a.password);
        }
      }

      const jsonStr = JSON.stringify(diskClone, null, 2);
      atomicWriteFileSync(configFile, jsonStr, 'utf8', 0o600);

      if (Array.isArray(diskClone.accounts) || Array.isArray(diskClone.users)) {
        try {
          atomicWriteFileSync(configFile + '.bak', jsonStr, 'utf8', 0o600);
        } catch (e) {}
      }

      const active = (cfg.accounts || [])
        .filter(a => a.enabled !== false && a.features?.keepAlive !== false)
        .map(a => ({
          name: a.name || a.user,
          user: a.user,
          password: encryptPassword(a.password),
          deviceCode: a.deviceCode
        }));
      const ctyunJson = {
        keepAliveSeconds: cfg.settings?.keepAliveSeconds || 60,
        accounts: active
      };
      atomicWriteFileSync(accountsJsonFile, JSON.stringify(ctyunJson, null, 2), 'utf8', 0o600);
      return true;
    } catch (e) {
      console.error('保存配置失败:', e);
      return false;
    }
  }

  function loadConfig() {
    const bakFile = configFile + '.bak';
    let cfg = null;
    let loadedFromBak = false;

    if (fs.existsSync(configFile)) {
      try {
        const content = fs.readFileSync(configFile, 'utf8').trim();
        if (content) {
          cfg = JSON.parse(content);
        } else {
          console.warn('⚠️ [配置检查] 主配置文件 app_config.json 为空 (0 字节)');
        }
      } catch (e) {
        console.error('⚠️ [配置损坏] 主配置文件 app_config.json 解析失败:', e.message);
        try {
          const corruptBak = path.join(dataDir, `app_config.corrupt.${Date.now()}.json`);
          fs.copyFileSync(configFile, corruptBak);
          console.warn(`⚠️ [安全保护] 已将损坏的配置现场安全备份至: ${corruptBak}`);
        } catch (err) {}
      }
    }

    if ((!cfg || (!Array.isArray(cfg.users) && !Array.isArray(cfg.accounts))) && fs.existsSync(bakFile)) {
      try {
        const bakContent = fs.readFileSync(bakFile, 'utf8').trim();
        if (bakContent) {
          const bakCfg = JSON.parse(bakContent);
          if (bakCfg && (Array.isArray(bakCfg.users) || Array.isArray(bakCfg.accounts))) {
            cfg = bakCfg;
            loadedFromBak = true;
            console.log('🛡️ [容灾自愈] 检测到主配置异常，已成功从自动备份文件 (app_config.json.bak) 完美恢复全量配置！');
          }
        }
      } catch (e) {
        console.error('读取备份配置文件失败:', e);
      }
    }

    if (cfg && (cfg.settings || cfg.accounts || cfg.users)) {
      const defaultSettings = getDefaultConfig().settings;
      cfg.settings = cfg.settings ? { ...defaultSettings, ...cfg.settings } : defaultSettings;
      if (!Array.isArray(cfg.accounts)) cfg.accounts = [];
      if (!Array.isArray(cfg.users)) cfg.users = [];

      if (cfg.settings?.notify && cfg.settings.notify.enabled) {
        const adminUser = cfg.users.find(u => u.username === 'admin' || u.role === 'admin');
        if (adminUser && !adminUser.notify) {
          adminUser.notify = { ...cfg.settings.notify };
        }
      }
      cfg.accounts.forEach(a => {
        if (!a.ownerId) a.ownerId = 'u_admin';
        if (!a.platform) a.platform = 'ctyun';
        if (a.password) a.password = decryptPassword(a.password);
      });

      if (loadedFromBak) {
        saveConfig(cfg);
      } else {
        try {
          const diskClone = JSON.parse(JSON.stringify(cfg));
          if (Array.isArray(diskClone.accounts)) {
            for (const a of diskClone.accounts) {
              if (a.password) a.password = encryptPassword(a.password);
            }
          }
          atomicWriteFileSync(bakFile, JSON.stringify(diskClone, null, 2), 'utf8', 0o600);
        } catch (e) {}
      }
      return cfg;
    }

    console.log('ℹ️ [系统初始化] 未检测到已有配置文件，正在初始化全新运行环境...');
    const defaultCfg = getDefaultConfig();
    saveConfig(defaultCfg);
    return defaultCfg;
  }

  return { getDefaultConfig, loadConfig, saveConfig, configFile, accountsJsonFile };
}

module.exports = { atomicWriteFileSync, createCryptoStore, createConfigStore };
