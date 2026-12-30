#!/usr/bin/env python3
"""校验 wist-baseline 仓库的 baseline.json 与内容文件。

检查项：
  * 清单 schema / package_version / baseline id 唯一；
  * recipe 与 platform 闭集匹配；
  * package 来源 artifact：相对路径安全、文件存在、size/sha256 一致、大小上限；
  * vendor 来源 artifact：只允许官方 Sysmon 下载地址，且与 windows/sysmon/sysmon.lock.json 一致；
  * windows_sysmon 配置：XML 良构、无 DTD/ENTITY、根元素 Sysmon、包含必需事件规则；
  * linux_audit 规则：禁 -D / -e / 监视 audit.log，且包含必需 key。

用法：
  python3 scripts/check_manifest.py [--root .] [--version X.Y.Z]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

MAX_BYTES = {
    "config": 512 * 1024,
    "rules": 256 * 1024,
    "installer": 32 * 1024 * 1024,
}
OFFICIAL_SYSMON_ZIP = "https://download.sysinternals.com/files/Sysmon.zip"
RECIPE_PLATFORMS = {
    "windows_sysmon": "windows",
    "linux_audit": "linux",
}
RECIPE_ROLES = {
    "windows_sysmon": {"config", "installer"},
    "linux_audit": {"rules"},
}
REQUIRED_EVENTS_XML = {
    "windows_sysmon": ["ProcessCreate", "NetworkConnect", "FileCreate", "FileDelete"],
}
REQUIRED_AUDIT_KEYS = ["wist_identity", "wist_exec"]


def fail(message: str) -> None:
    print(f"check_manifest: {message}", file=sys.stderr)
    sys.exit(1)


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_relative_path(path: str) -> pathlib.Path:
    if not isinstance(path, str) or not path:
        fail("artifact path 为空")
    if path.startswith("/") or path.startswith("\\"):
        fail(f"artifact path 不能是绝对路径：{path}")
    if "\\" in path:
        fail(f"artifact path 必须使用 POSIX 分隔符：{path}")
    candidate = pathlib.PurePosixPath(path)
    if any(part in ("", ".", "..") for part in candidate.parts):
        fail(f"artifact path 非法：{path}")
    return pathlib.Path(*candidate.parts)


def check_xml(path: pathlib.Path, recipe: str) -> None:
    raw = path.read_bytes()
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        fail(f"{path}: 禁止 DOCTYPE / ENTITY")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as err:
        fail(f"{path}: XML 非良构：{err}")
    if root.tag != "Sysmon":
        fail(f"{path}: 根元素必须是 Sysmon（实际 {root.tag}）")
    if not root.attrib.get("schemaversion"):
        fail(f"{path}: 缺少 schemaversion")
    filtering = root.find("EventFiltering")
    if filtering is None:
        fail(f"{path}: 缺少 EventFiltering")
    present = {child.tag for child in filtering.iter()}
    for event in REQUIRED_EVENTS_XML.get(recipe, []):
        if event not in present:
            fail(f"{path}: 缺少必需事件规则 {event}")


def check_audit_rules(path: pathlib.Path) -> None:
    text = path.read_text(encoding="utf-8")
    if "/var/log/audit/audit.log" in text and any(
        "/var/log/audit/audit.log" in line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ):
        fail(f"{path}: 禁止监视 /var/log/audit/audit.log（会形成读日志反馈环）")
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        fail(f"{path}: 没有任何审计规则")
    for line in lines:
        if not line.startswith("-"):
            fail(f"{path}: 规则行必须以 '-' 开头：{line}")
        if re.search(r"(^|\s)-D(\s|$)", line):
            fail(f"{path}: 禁止 -D（会清空客户既有规则）：{line}")
        if re.search(r"(^|\s)-e(?:\s|$)", line):
            fail(f"{path}: 禁止 -e（不可变/开关设置）：{line}")
    keys = set(re.findall(r"-k\s+([A-Za-z0-9_.-]+)", text))
    for key in REQUIRED_AUDIT_KEYS:
        if key not in keys:
            fail(f"{path}: 缺少必需 key {key}")


def check_lock(root: pathlib.Path, artifact: dict) -> None:
    lock_path = root / "windows/sysmon/sysmon.lock.json"
    if not lock_path.is_file():
        fail("vendor sysmon artifact 缺少 windows/sysmon/sysmon.lock.json")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    for field in ("url", "sha256", "size", "version"):
        if artifact.get(field) != lock.get(field):
            fail(
                f"baseline.json installer.{field}={artifact.get(field)!r} 与 "
                f"sysmon.lock.json 的 {lock.get(field)!r} 不一致"
            )
    executable = artifact.get("executable")
    executable_sha = artifact.get("executable_sha256")
    executables = lock.get("executables") or {}
    if not executable or executable not in executables:
        fail(f"installer.executable={executable!r} 不在 sysmon.lock.json executables 中")
    if executable_sha != executables[executable].get("sha256"):
        fail("installer.executable_sha256 与 sysmon.lock.json 不一致")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="")
    parser.add_argument("--version", default="")
    args = parser.parse_args()

    root = (
        pathlib.Path(args.root).resolve()
        if args.root
        else pathlib.Path(__file__).resolve().parent.parent
    )
    manifest_path = root / "baseline.json"
    if not manifest_path.is_file():
        fail(f"缺少 {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "wist.baseline/v1":
        fail(f"schema 必须为 wist.baseline/v1（实际 {manifest.get('schema')!r}）")

    version_file = root / "version.txt"
    file_version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else ""
    package_version = manifest.get("package_version", "")
    if file_version and package_version != file_version:
        fail(f"package_version={package_version!r} 与 version.txt={file_version!r} 不一致")
    if args.version and package_version != args.version:
        fail(f"package_version={package_version!r} 与 --version={args.version!r} 不一致")

    baselines = manifest.get("baselines")
    if not isinstance(baselines, list) or not baselines:
        fail("baselines 不能为空")
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for entry in baselines:
        baseline_id = entry.get("id")
        platform = entry.get("platform")
        recipe = entry.get("recipe")
        if not isinstance(baseline_id, str) or not baseline_id:
            fail("baseline id 为空")
        if baseline_id in seen_ids:
            fail(f"baseline id 重复：{baseline_id}")
        seen_ids.add(baseline_id)
        if recipe not in RECIPE_PLATFORMS:
            fail(f"{baseline_id}: 未知 recipe {recipe!r}")
        if platform != RECIPE_PLATFORMS[recipe]:
            fail(f"{baseline_id}: recipe {recipe} 只支持平台 {RECIPE_PLATFORMS[recipe]}")
        if not isinstance(entry.get("version"), str) or not entry["version"]:
            fail(f"{baseline_id}: 缺少 version")
        artifacts = entry.get("artifacts")
        if not isinstance(artifacts, list) or not artifacts:
            fail(f"{baseline_id}: artifacts 不能为空")
        roles = set()
        for artifact in artifacts:
            role = artifact.get("role")
            if role not in RECIPE_ROLES[recipe]:
                fail(f"{baseline_id}: 未知 role {role!r}（recipe {recipe}）")
            roles.add(role)
            size = artifact.get("size")
            if not isinstance(size, int) or size <= 0:
                fail(f"{baseline_id}/{role}: size 非法：{size!r}")
            limit = MAX_BYTES[role]
            if size > limit:
                fail(f"{baseline_id}/{role}: size {size} 超过上限 {limit}")
            declared_sha = artifact.get("sha256")
            if not isinstance(declared_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", declared_sha):
                fail(f"{baseline_id}/{role}: sha256 非法")
            source = artifact.get("source")
            if source == "package":
                rel = check_relative_path(artifact.get("path"))
                if rel.as_posix() in seen_paths:
                    fail(f"artifact path 重复：{rel}")
                seen_paths.add(rel.as_posix())
                file_path = root / rel
                if not file_path.is_file():
                    fail(f"{baseline_id}/{role}: 缺少文件 {rel}")
                actual_size = file_path.stat().st_size
                if actual_size != size:
                    fail(f"{baseline_id}/{role}: size 不符（声明 {size}，实际 {actual_size}）")
                actual_sha = sha256_of(file_path)
                if actual_sha != declared_sha:
                    fail(
                        f"{baseline_id}/{role}: sha256 不符（声明 {declared_sha}，实际 {actual_sha}）"
                    )
                if role == "config":
                    check_xml(file_path, recipe)
                if role == "rules":
                    check_audit_rules(file_path)
            elif source == "vendor":
                if recipe != "windows_sysmon" or role != "installer":
                    fail(f"{baseline_id}/{role}: 只有 windows_sysmon 的 installer 可以是 vendor 来源")
                if artifact.get("url") != OFFICIAL_SYSMON_ZIP:
                    fail(f"{baseline_id}/{role}: vendor url 只允许 {OFFICIAL_SYSMON_ZIP}")
                if not artifact.get("version"):
                    fail(f"{baseline_id}/{role}: vendor artifact 缺少 version")
                if not artifact.get("executable") or not artifact.get("executable_sha256"):
                    fail(f"{baseline_id}/{role}: vendor artifact 缺少 executable/executable_sha256")
                check_lock(root, artifact)
            else:
                fail(f"{baseline_id}/{role}: 未知 source {source!r}")
        if recipe == "windows_sysmon" and "config" not in roles:
            fail(f"{baseline_id}: windows_sysmon 必须包含 config artifact")
        if recipe == "linux_audit" and "rules" not in roles:
            fail(f"{baseline_id}: linux_audit 必须包含 rules artifact")

    print(
        f"check_manifest: ok (package_version={package_version}, baselines={len(baselines)})"
    )


if __name__ == "__main__":
    main()
