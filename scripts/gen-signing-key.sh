#!/usr/bin/env bash
# 一次性生成安全基线内容包的**签名密钥对**（Ed25519）—— 一把，不做多密钥共存。
#
# 与知识库包签名同形但**独立密钥**（baseline 会改终端系统配置，不共用 trust anchor）：
#   发布侧签（私钥在 CI secret `BASELINE_SIGNING_KEY`）→ 网关验证（只配公钥）。
#
# 用法：
#   ./scripts/gen-signing-key.sh [输出目录（默认 .）]
#
# 产物：
#   baseline-signing.pkcs8.pem   私钥 → 放进本仓 CI secret `BASELINE_SIGNING_KEY`
#   baseline-signing.pub.pem     公钥 → 可公开；部署侧拷到网关配置目录并在 `[baseline]`
#                                signing_public_key_file 中指向它
#
# ⚠️ 在**可信且离线**的机器上跑；私钥别入库、别贴进聊天工具、别放到被管机器上。
#    私钥丢了 = 以后的内容包都签不出来（要重新生成并到每台网关换公钥）。
set -euo pipefail

OUT="${1:-.}"
mkdir -p "${OUT}"
command -v openssl >/dev/null 2>&1 || { echo "需要 openssl" >&2; exit 1; }

openssl genpkey -algorithm ed25519 -out "${OUT}/baseline-signing.pkcs8.pem"
openssl pkey -in "${OUT}/baseline-signing.pkcs8.pem" \
  -pubout -out "${OUT}/baseline-signing.pub.pem"
chmod 600 "${OUT}/baseline-signing.pkcs8.pem"

echo "私钥 → ${OUT}/baseline-signing.pkcs8.pem"
echo "        放进 GitHub secret：Settings → Secrets → Actions → 新建 BASELINE_SIGNING_KEY（内容=整个 PEM）"
echo "公钥 → ${OUT}/baseline-signing.pub.pem"
echo "        可入库/可公开；部署侧拷成 <网关配置目录>/state/baseline-signing.pub.pem，"
echo "        并在 wist-gateway.toml 里写 [baseline] signing_public_key_file = \"state/baseline-signing.pub.pem\""
