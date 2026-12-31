FROM node:22-bookworm-slim AS builder

ARG NPM_REGISTRY=https://registry.npmjs.org
WORKDIR /app

COPY package.json package-lock.json ./

# 安装纯净精简生产依赖 (仅需原生 ws 协议库，使用 npm ci 保证锁文件一致性)
RUN npm config set registry "$NPM_REGISTRY" && \
    npm ci --omit=dev --no-audit && \
    rm -rf /root/.npm && \
    find node_modules -type f \( -name 'README.md' -o -name 'CHANGELOG.md' \) -delete && \
    find node_modules -type d \( -name '.github' -o -name 'test' -o -name 'tests' -o -name 'examples' \) -prune -exec rm -rf {} +

# -------------------------------------------------------------
# 运行环境：Node 22 + 移动公众协议侧车 Python 3 运行时
# -------------------------------------------------------------
FROM node:22-bookworm-slim

ARG PIP_INDEX_URL=https://pypi.org/simple
WORKDIR /app

ENV TZ=Asia/Shanghai \
    PORT=8571 \
    CTYUN_DATA_DIR=/app/data \
    PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    ECLOUD_PYTHON=/usr/bin/python3 \
    ECLOUD_CRED_FILE=/app/data/ecloud_credentials.json \
    ECLOUD_SESSION_FILE=/app/data/ecloud_sessions.json \
    ECLOUD_LOGIN_RATE_LIMIT_FILE=/app/data/ecloud_login_rate_limit.json

COPY app/ecloud_engine/requirements.txt /tmp/ecloud_requirements.txt

# ca-certificates：天翼云 HTTPS
# python3 + requests + pycryptodome：移动公众协议侧车（app/ecloud_engine/sidecar.py）运行时；
# 安装完成后移除 python3-pip，减小镜像体积与运行时攻击面。
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone && \
    apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates python3 python3-pip && \
    pip3 install --no-cache-dir --break-system-packages \
        -i "$PIP_INDEX_URL" \
        -r /tmp/ecloud_requirements.txt && \
    apt-get purge -y --auto-remove python3-pip && \
    rm -rf /tmp/ecloud_requirements.txt /var/lib/apt/lists/* /tmp/* /var/tmp/* /root/.cache

# 从构建阶段拷贝极速轻量 node_modules 并以非 root 用户 node (UID 1000) 运行
COPY --from=builder /app/node_modules ./node_modules
COPY package.json ./
COPY app ./app
COPY server.js ./

# 侧车源码不携带任何 Python 字节码缓存，预建 data 目录并移交归属权给 node 用户
RUN find /app/app/ecloud_engine -name '__pycache__' -type d -prune -exec rm -rf {} + || true && \
    mkdir -p /app/data/devices /app/data/logs && \
    chown -R node:node /app

USER node

EXPOSE 8571

VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8571) + '/api/status').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
