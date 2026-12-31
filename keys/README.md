# baseline 签名密钥

- `baseline-signing.pub.pem`：baseline 包验签公钥。**不进网关配置文件**：由网关管理面
  「知识库 → 录入基线库」录入（`POST /api/v1/admin/baselines/trust-anchor`），或由
  wist-center 经 gwlinkd 同步（`POST /api/v1/gateway/baseline-trust-anchor`）。
- 私钥**不入库**：只能保存在发布 CI secret `BASELINE_SIGNING_KEY`（内容为整个 PKCS#8 PEM）。

## 当前状态

- 2026-12-30 初始化阶段生成了 `0.1.0-alpha` 使用的密钥对；私钥不在仓库内。
- 正式发布前可按 `scripts/gen-signing-key.sh` 重新生成生产密钥对，将新公钥替换本文件，
  并把新私钥写入 CI secret（公钥与私钥必须配对；`release.yml` 会用本文件验证签名，不配对直接失败）。
- 密钥轮换：所有网关同步替换公钥（管理面重新录入或中心同步，覆盖单例信任锚）；
  旧包需要重新签名（当前不支持多密钥共存）；历史包记录里的 `signed_by` 保留当时指纹。

## 与其它密钥的关系

- 与 `wist-knowledge` 的 `knowledge-signing.pub.pem` **分离**：baseline 会改终端系统配置，不共用 trust anchor。
- 与安装脚本签名密钥方向相反：安装脚本是网关签/主机验；baseline 是发布侧签/网关验。
