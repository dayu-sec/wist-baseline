# wist-baseline

wist 的**端点安全基线**内容仓：声明各平台安全组件的期望终态（配置 + 相关服务安装 + 服务开通），
由 gateway 验签/激活、agentd 的 `security_baseline` reconciler 按固定 recipe 收敛。

本仓只放**内容与清单**，不放采集目录（那是 [`wist-knowledge`](../wist-knowledge)），也不放
Sysmon 二进制（见下方“Sysmon 来源与许可”）。

设计与实施计划：

- [`wist-agentd/docs/design/endpoint-security-baseline-design.md`](../wist-agentd/docs/design/endpoint-security-baseline-design.md)
- [`wist-agentd/docs/design/endpoint-security-baseline-development-plan.md`](../wist-agentd/docs/design/endpoint-security-baseline-development-plan.md)

## 文件

| 文件 | 作用 |
| --- | --- |
| `baseline.json` | 包清单：`schema = wist.baseline/v1`、`package_version`、`baselines[]`（id/platform/version/recipe/artifacts/requires） |
| `windows/sysmon/sysmonconfig.xml` | `windows.sysmon` 的配置 artifact：覆盖 Event ID 1/3/11/23 |
| `windows/sysmon/sysmon.lock.json` | Sysmon 官方安装包 provenance 锁定（URL / 版本 / zip sha256 / 可执行文件 sha256 / EULA 摘要） |
| `linux/audit/95-wist-baseline.rules` | `linux.audit` 的规则 artifact：账号身份文件 watch + `execve` 审计；禁 `-D` / `-e` / 监视 `audit.log` |
| `keys/baseline-signing.pub.pem` | 包验签公钥（网关管理面「知识库 → 录入基线库」录入，或由中心经 gwlinkd 同步；不进网关配置文件） |
| `scripts/check_manifest.py` | 清单/内容静态校验（CI 与打包前强制执行） |
| `scripts/package.sh` | 打包 `wist-baseline-<version>.tar.gz` + `.sha256` + 可选 `.sig` |
| `scripts/gen-signing-key.sh` | 生成 Ed25519 签名密钥对（离线执行，私钥只进 CI secret） |

## 当前基线条目（v0.1.0-alpha）

| baseline id | platform | recipe | artifacts | 版本 |
| --- | --- | --- | --- | --- |
| `windows.sysmon` | windows | `windows_sysmon` | `installer`（vendor）+ `config`（package） | `15.31+2026.12.1` |
| `linux.audit` | linux | `linux_audit` | `rules`（package） | `2026.12.1` |

- `package_version` 跟本仓 `version.txt`（`0.1.0-alpha`）；条目的 `version` 是内容/工具版本。
- 两个 recipe 都是 agentd 代码闭集；服务端不能指定命令/路径/参数，内容文件路径与校验由 recipe 常量决定。
- 必需事件/必需审计 key 也由 agentd recipe 常量校验，本仓 `check_manifest.py` 做发布前静态守门。

## Artifact 来源

- **`source: "package"`**：文件在包内，`path` / `sha256` / `size` 必须与包内容一致。
- **`source: "vendor"`**：仅 `windows_sysmon` 的 `installer` 允许，指向官方固定 URL 与 sha256，
  不在本仓/官方发布包内携带二进制；必须与 `windows/sysmon/sysmon.lock.json` 一致。

### Sysmon 来源与许可

Sysinternals EULA 明确禁止“publish the software for others to copy”，因此：

- 本仓与官方发布包**不携带 Sysmon zip / exe**；
- `baseline.json` 的 `installer` 以 `source: "vendor"` 锁定官方下载地址、版本、zip 与 `sysmon64.exe` 摘要；
- 网关侧通过 `[baseline] allow_vendor_installer_fetch`（默认关闭）决定是否按 vendor 锁定拉取并缓存到内容库，
  由网关下发给已激活的 agent；
- 客户可使用 `source: "package"` 构建**自有**导入包（客户自行满足 Sysinternals 许可），或由 MDM/GPO 预装 Sysmon，
  此时 agentd 的安装步骤为 skipped，仅收敛配置与服务开通；
- 激活 `windows.sysmon` 基线即视为接受 EULA（agentd 安装时使用固定参数 `-accepteula`），管理面与运维文档需明示。

## 打包与签名

```bash
# 生成一对新的签名密钥（离线可信机器；私钥别入库）
./scripts/gen-signing-key.sh /secure/path
# 公钥拷入 keys/baseline-signing.pub.pem（与生产私钥必须配对）
# 私钥写入 GitHub secret：BASELINE_SIGNING_KEY（内容=整个 PKCS#8 PEM）

# 本地校验清单
python3 scripts/check_manifest.py

# 预览打包
./scripts/package.sh --dry-run

# 产出并签名（本地/CI）
BASELINE_SIGNING_KEY=/secure/path/baseline-signing.pkcs8.pem ./scripts/package.sh --out dist
```

产物：

```text
dist/wist-baseline-<version>.tar.gz
dist/wist-baseline-<version>.tar.gz.sha256
dist/wist-baseline-<version>.tar.gz.sig     # Ed25519 over sha256 hex 文本（原始字节）
```

验签（网关同口径）：

```bash
SHA=$(cut -d' ' -f1 dist/wist-baseline-<version>.tar.gz.sha256)
printf '%s' "$SHA" > /tmp/baseline-sha.txt
base64 -d < dist/wist-baseline-<version>.tar.gz.sig > /tmp/baseline-sig.bin
openssl pkeyutl -verify -pubin -inkey keys/baseline-signing.pub.pem -rawin \
  -in /tmp/baseline-sha.txt -sigfile /tmp/baseline-sig.bin
```

## 发布通道

与知识库一致：`alpha → beta → main`，tag `vX.Y.Z-alpha` / `vX.Y.Z-beta` / `vX.Y.Z`。
`version.txt` 是版本权威；`baseline.json` 的 `package_version` 必须与它一致（`check_manifest.py` 强制）。
`.github/workflows/ci.yml` 做清单/内容校验与打包 dry-run；`.github/workflows/release.yml` 打 tag 时用
`BASELINE_SIGNING_KEY` 签名并校验签名与仓内公钥配对，产出 GitHub Release 资产。

## 版本兼容（v1）

- 不发布 `compat.json`；兼容由 `schema = wist.baseline/v1`、recipe 闭集与网关/agentd 版本门控共同约束。
- 新增 recipe 必须先在 agentd 实现（未知 recipe 的条目不生效）；修改校验常量或路径需要同步 agentd 版本。
- 变更基线内容时 bump 对应条目的 `version`（以及发布包 `version.txt`/`package_version`）。
