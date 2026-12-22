#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""契约驱动的启动前与构建期文件 SHA256 完整性硬断言工具（Fail-Closed）。

通过外部 JSON 契约文件声明需要锁定的受控文件及其预期 SHA256，
避免在源码中硬编码任何私有路径或二进制文件名。

契约格式示例:
{
  "files": {
    "/opt/sglang-pd-ops/configs/prefill.env": "<64-char-hex-sha256>"
  },
  "required_env": ["ROLE", "SGLANG_HOST_IP"]
}
"""
import argparse
import hashlib
import json
import os
import re
import sys
from typing import Dict, List

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_manifest(
    manifest_path: str,
    base_dir: str = "",
    check_env: bool = False,
    allow_placeholder: bool = False,
) -> List[str]:
    failures: List[str] = []
    if not os.path.isfile(manifest_path):
        return [f"完整性契约文件不存在: {manifest_path}"]

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            spec = json.load(f)
    except Exception as exc:
        return [f"无法解析完整性契约 JSON ({manifest_path}): {exc}"]

    if not isinstance(spec, dict):
        return [f"完整性契约顶层必须为 JSON 对象: {manifest_path}"]

    files_map: Dict[str, str] = spec.get("files", {})
    if not isinstance(files_map, dict):
        return ["完整性契约字段 'files' 必须为对象映射"]

    for raw_path, expected_sha in sorted(files_map.items()):
        target = raw_path
        if base_dir and not os.path.isabs(raw_path):
            target = os.path.join(base_dir, raw_path)

        if expected_sha == "SKIP_PLACEHOLDER":
            if allow_placeholder:
                sys.stderr.write(f"[警告] 已显式启用 --allow-placeholder，跳过占位符校验: {raw_path}\n")
                continue
            failures.append(
                f"契约包含未替换的占位符 SKIP_PLACEHOLDER（默认 Fail-Closed 拒绝）: {raw_path}"
            )
            continue

        if not isinstance(expected_sha, str) or not HEX64_RE.fullmatch(expected_sha):
            failures.append(f"预期 SHA256 格式非法（需 64 位十六进制）: {raw_path} -> {expected_sha!r}")
            continue
        if not os.path.isfile(target):
            failures.append(f"受控文件缺失: {target}")
            continue

        try:
            actual_sha = sha256_file(target)
        except OSError as exc:
            failures.append(f"读取受控文件失败: {target} ({exc})")
            continue

        if actual_sha.lower() != expected_sha.lower():
            failures.append(
                f"SHA256 不匹配: {target} (expected={expected_sha.lower()}, actual={actual_sha.lower()})"
            )

    if check_env:
        req_env = spec.get("required_env", [])
        if not isinstance(req_env, list):
            failures.append("完整性契约字段 'required_env' 必须为字符串数组")
        else:
            for var_name in req_env:
                if not isinstance(var_name, str) or not var_name.strip():
                    failures.append(f"required_env 包含非法变量名: {var_name!r}")
                elif not os.environ.get(var_name):
                    failures.append(f"缺少必填运行环境变量: {var_name}")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="契约驱动的文件 SHA256 完整性硬断言")
    parser.add_argument("--manifest", required=True, help="JSON 完整性契约路径")
    parser.add_argument("--base-dir", default="", help="契约内相对路径的根目录")
    parser.add_argument("--check-env", action="store_true", help="同时校验契约内声明的 required_env")
    parser.add_argument(
        "--allow-placeholder",
        action="store_true",
        help="允许跳过 SKIP_PLACEHOLDER 占位条目（仅限本地模板调试，生产环境严禁使用）",
    )
    args = parser.parse_args()

    failures = verify_manifest(
        args.manifest,
        base_dir=args.base_dir,
        check_env=args.check_env,
        allow_placeholder=args.allow_placeholder,
    )
    result = {
        "manifest": args.manifest,
        "passed": len(failures) == 0,
        "failure_count": len(failures),
        "failures": failures,
    }
    payload = json.dumps(result, indent=2, ensure_ascii=False)
    print(payload)
    if failures:
        sys.stderr.write(payload + "\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
