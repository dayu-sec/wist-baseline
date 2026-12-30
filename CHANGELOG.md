# Changelog

## 0.1.0-alpha（2026-12-30）

首个开发版基线内容：

- 新增 `windows.sysmon`（recipe `windows_sysmon`）：
  - `windows/sysmon/sysmonconfig.xml`：覆盖 Event ID 1（ProcessCreate）、3（NetworkConnect）、
    11（FileCreate）、23（FileDelete）；Web/脚本/下载宿主进程连接与 Web 根目录文件事件；
  - `windows/sysmon/sysmon.lock.json`：锁定官方 Sysmon 15.31 下载地址、zip sha256、可执行文件 sha256、
    EULA 摘要；**不携带二进制**（EULA 禁止再分发；`installer` 为 `vendor` 来源）；
- 新增 `linux.audit`（recipe `linux_audit`）：
  - `linux/audit/95-wist-baseline.rules`：账号/权限文件 watch 与 64 位 `execve` 审计，
    key `wist_identity` / `wist_exec`；不包含 `-D` / `-e`，不监视 `audit.log`；
- 新增 `baseline.json`（`wist.baseline/v1`）与 `scripts/check_manifest.py` 静态校验；
- 新增 `scripts/package.sh` / `scripts/gen-signing-key.sh`、CI 与 Release 工作流；
- 新增 `_gal` 版本/标签工作流（`alpha → beta → main`）。
