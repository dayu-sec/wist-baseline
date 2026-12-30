#!/usr/bin/env bash
# 把安全基线内容打包成可下发制品：`wist-baseline-<version>.tar.gz`
#
# 用法：
#   ./scripts/package.sh                        # 版本取自 version.txt
#   ./scripts/package.sh --version 0.1.0-alpha
#   ./scripts/package.sh --out dist
#   ./scripts/package.sh --dry-run
#
# 产物：
#   <out>/wist-baseline-<version>.tar.gz          顶层一层同名目录
#   <out>/wist-baseline-<version>.tar.gz.sha256
#   <out>/wist-baseline-<version>.tar.gz.sig      仅 BASELINE_SIGNING_KEY 给定时产出
#
# 说明：
#   * 官方发布**不携带 Sysmon 二进制**（Sysinternals EULA 禁止再分发）；清单中的 installer 为
#     `source = vendor` 锁定（官方 URL + sha256 + 版本，见 windows/sysmon/sysmon.lock.json）。
#     网关是否允许按 vendor 直链抓取由网关配置决定；客户离线镜像可用自有包构建。
#   * 签名与知识库包一致：Ed25519 私钥签 `.sha256` 里那串十六进制摘要的原始字节。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/dist"
VERSION=""
DRY_RUN=0

# 包内容（白名单；实际 package 来源 artifact 路径由 baseline.json 决定，这里同步校验）。
PACKAGE_FILES=(
  baseline.json
  windows/sysmon/sysmon.lock.json
  windows/sysmon/sysmonconfig.xml
  linux/audit/95-wist-baseline.rules
)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数：$1（--help 看用法）" >&2; exit 2 ;;
  esac
done

FILE_VERSION=""
if [[ -f "${ROOT}/version.txt" ]]; then
  FILE_VERSION="$(tr -d '[:space:]' < "${ROOT}/version.txt")"
fi
[[ -n "${VERSION}" ]] || VERSION="${FILE_VERSION}"
[[ -n "${VERSION}" ]] || { echo "版本为空：version.txt 缺失或为空，用 --version 指定" >&2; exit 2; }

# 通道只认 -alpha / -beta（与其它制品仓一致）。
CORE_VERSION="${VERSION%%-*}"
CHANNEL=""
if [[ "${VERSION}" != "${CORE_VERSION}" ]]; then
  CHANNEL="${VERSION#*-}"
  case "${CHANNEL}" in
    alpha | beta) ;;
    *)
      echo "通道后缀只认 -alpha / -beta（收到：${VERSION}）" >&2
      exit 2
      ;;
  esac
fi

if [[ -n "${FILE_VERSION}" && "${VERSION}" != "${FILE_VERSION}" ]]; then
  echo "版本不一致：--version=${VERSION}，version.txt=${FILE_VERSION}" >&2
  exit 2
fi

python3 "${ROOT}/scripts/check_manifest.py" --root "${ROOT}" --version "${VERSION}"

for name in "${PACKAGE_FILES[@]}"; do
  [[ -f "${ROOT}/${name}" ]] || { echo "缺文件：${ROOT}/${name}" >&2; exit 2; }
done

PACKAGE="wist-baseline-${VERSION}"
TARBALL="${OUT}/${PACKAGE}.tar.gz"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] 不去写盘。会做的事："
  echo "  版本        ${VERSION}${CHANNEL:+（通道 ${CHANNEL}）}"
  echo "  顶层目录    ${PACKAGE}/"
  echo "  内容        ${PACKAGE_FILES[*]}"
  echo "  产物        ${TARBALL}"
  echo "              ${TARBALL}.sha256"
  if [[ -n "${BASELINE_SIGNING_KEY:-}" ]]; then
    echo "              ${TARBALL}.sig（会用 ${BASELINE_SIGNING_KEY} 签）"
  else
    echo "  签名        无（BASELINE_SIGNING_KEY 未设置）"
  fi
  exit 0
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
DEST="${STAGE}/${PACKAGE}"
mkdir -p "${DEST}"
for name in "${PACKAGE_FILES[@]}"; do
  mkdir -p "${DEST}/$(dirname "${name}")"
  cp "${ROOT}/${name}" "${DEST}/${name}"
done

mkdir -p "${OUT}"
rm -f "${TARBALL}" "${TARBALL}.sha256" "${TARBALL}.sig"
tar -czf "${TARBALL}" -C "${STAGE}" "${PACKAGE}"
SHA="$(sha256_of "${TARBALL}")"
printf '%s  %s\n' "${SHA}" "$(basename "${TARBALL}")" > "${TARBALL}.sha256"

if [[ -n "${BASELINE_SIGNING_KEY:-}" ]]; then
  msg="$(mktemp)"
  sig="$(mktemp)"
  printf '%s' "${SHA}" > "${msg}"
  if ! openssl pkeyutl -sign -rawin -inkey "${BASELINE_SIGNING_KEY}" -in "${msg}" -out "${sig}" >/dev/null 2>&1; then
    rm -f "${msg}" "${sig}"
    echo "签名失败：需要 OpenSSL >= 3.0 做 Ed25519 原始签名（本机：$(openssl version 2>/dev/null || echo 未找到 openssl)）。" >&2
    exit 1
  fi
  base64 < "${sig}" | tr -d '\n' > "${TARBALL}.sig"
  printf '\n' >> "${TARBALL}.sig"
  rm -f "${msg}" "${sig}"
  echo "  签名      $(basename "${TARBALL}").sig（Ed25519，签的就是上面那串 sha256）"
else
  echo "  签名      无（BASELINE_SIGNING_KEY 未设置）"
  echo "            → 配了验签公钥的网关/发布门禁会拒收这份包；正式发布请走 CI（secret BASELINE_SIGNING_KEY）"
fi

echo "已打包 → ${TARBALL}"
echo "  顶层目录  ${PACKAGE}/"
echo "  条目数    $(tar -tzf "${TARBALL}" | wc -l | tr -d ' ')"
echo "  摘要      $(cat "${TARBALL}.sha256")"
