#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""非侵入式运行态 /proc/<pid>/maps 动态库审计工具（Linux 宿主机适用）。

在不侵入容器、不重启服务的前提下，检查推理容器内全部调度进程（如 sglang::scheduler）
实际内存映射的核心共享库路径、SHA256 与 (deleted) 幽灵映射状态，支持可选外部哈希契约校验。
"""
import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Set

SO_SUFFIX_RE = re.compile(r"\.so(\.[0-9]+)*$")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_maps_lines(lines: List[str], keywords: List[str]) -> Dict[str, bool]:
    """解析 /proc/<pid>/maps 文本行，返回 {so_path: is_deleted}。"""
    hits: Dict[str, bool] = {}
    for line in lines:
        parts = line.strip().split(None, 5)
        if len(parts) < 6 or not parts[5].startswith("/"):
            continue
        raw_path = parts[5]
        is_deleted = raw_path.endswith(" (deleted)")
        so_path = raw_path[:-10] if is_deleted else raw_path
        if any(k in so_path for k in keywords) and SO_SUFFIX_RE.search(so_path):
            hits[so_path] = hits.get(so_path, False) or is_deleted
    return hits


def load_pinned_spec(path: str) -> Dict[str, str]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("pinned-libs JSON 必须为 {so_path: sha256} 映射")
    return {str(k): str(v).lower() for k, v in data.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description="非侵入式审计运行中推理容器 /proc/<pid>/maps 核心动态库")
    parser.add_argument("container", help="目标容器名称")
    parser.add_argument("--runtime", default=os.environ.get("CONTAINER_RUNTIME", "nerdctl"), help="容器运行时 (nerdctl/docker)")
    parser.add_argument("--proc-match", default="sglang::scheduler", help="用于匹配调度进程的 cmdline 子串")
    parser.add_argument(
        "--lib-keywords",
        default="libnccl,flash,sgl_kernel,deep_gemm,tilelang,triton",
        help="逗号分隔的目标共享库关键字过滤列表",
    )
    parser.add_argument("--pinned-libs", default="", help="可选：JSON 文件，声明 {容器内so路径: 预期sha256}")
    args = parser.parse_args()

    if args.container.startswith("-") or any(ch.isspace() for ch in args.container):
        sys.stderr.write(f"[错误] 容器名称非法: {args.container!r}\n")
        return 2

    keywords = [k.strip() for k in args.lib_keywords.split(",") if k.strip()]
    try:
        pinned = load_pinned_spec(args.pinned_libs)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"[错误] 加载 --pinned-libs 失败: {exc}\n")
        return 2

    try:
        proc = subprocess.Popen(
            [args.runtime, "inspect", "--", args.container],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err = proc.communicate()
    except OSError as exc:
        sys.stderr.write(f"[错误] 无法调用容器运行时 '{args.runtime}': {exc}\n")
        return 1

    if proc.returncode != 0:
        sys.stderr.write(f"[错误] {args.runtime} inspect 失败: {err.decode('utf-8', 'replace')}\n")
        return 1

    try:
        objs = json.loads(out.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"[错误] 解析 inspect 输出 JSON 失败: {exc}\n")
        return 1
    if not objs:
        sys.stderr.write("[错误] inspect 返回空结果\n")
        return 1

    root_pid = int(objs[0].get("State", {}).get("Pid", 0) or 0)
    if root_pid <= 0 or not os.path.exists(f"/proc/{root_pid}/ns/mnt"):
        sys.stderr.write(f"[错误] 容器未运行或主进程 PID 无效: {args.container} (pid={root_pid})\n")
        return 1

    mnt_ns = os.readlink(f"/proc/{root_pid}/ns/mnt")
    matched_pids: List[int] = []
    scanned_pids: List[int] = []
    lib_pids: Dict[str, Set[int]] = {}
    deleted_libs: Set[str] = set()
    scan_errors: List[str] = []

    for pdir in sorted(glob.glob("/proc/[0-9]*")):
        try:
            if os.readlink(f"{pdir}/ns/mnt") != mnt_ns:
                continue
            pid = int(os.path.basename(pdir))
            with open(f"{pdir}/cmdline", "rb") as cf:
                cl = cf.read().decode("utf-8", "replace").replace("\x00", " ")
            if args.proc_match in cl or "sglang.launch_server" in cl:
                scanned_pids.append(pid)
                if args.proc_match in cl:
                    matched_pids.append(pid)
                with open(f"{pdir}/maps", "r", encoding="utf-8", errors="replace") as mf:
                    hits = parse_maps_lines(mf.readlines(), keywords)
                for so_p, is_del in hits.items():
                    lib_pids.setdefault(so_p, set()).add(pid)
                    if is_del:
                        deleted_libs.add(so_p)
        except OSError:
            continue
        except Exception as exc:
            scan_errors.append(f"{pdir}: {exc}")

    failures: List[str] = []
    if not matched_pids:
        failures.append(f"未检测到匹配 '{args.proc_match}' 的运行中进程")
    if deleted_libs:
        failures.append("检测到已删除文件的幽灵内存映射 (deleted): " + ", ".join(sorted(deleted_libs)))
    if scan_errors:
        failures.append("扫描异常: " + "; ".join(scan_errors[:5]))

    loaded = {}
    root_fs = f"/proc/{root_pid}/root"
    for so_p, pids in sorted(lib_pids.items()):
        host_p = root_fs + so_p
        if os.path.isfile(host_p):
            try:
                sha = sha256_file(host_p)
            except OSError as exc:
                sha = "READ_ERROR"
                failures.append(f"读取映射文件失败: {so_p} ({exc})")
        else:
            sha = "MISSING"
            failures.append(f"映射文件缺失: {so_p}")
        loaded[so_p] = {
            "sha256": sha,
            "pid_count": len(pids),
            "deleted_mapping": so_p in deleted_libs,
        }

    for expect_path, expect_sha in sorted(pinned.items()):
        if expect_path not in loaded:
            failures.append(f"契约要求的核心动态库未加载: {expect_path}")
        elif loaded[expect_path]["sha256"] != expect_sha:
            failures.append(
                f"核心动态库 SHA256 漂移: {expect_path} got={loaded[expect_path]['sha256']} expect={expect_sha}"
            )

    report = {
        "container": args.container,
        "runtime": args.runtime,
        "root_pid": root_pid,
        "matched_process_count": len(matched_pids),
        "matched_pids": matched_pids,
        "scanned_process_count": len(scanned_pids),
        "scanned_pids": scanned_pids,
        "loaded_libraries": loaded,
        "deleted_libraries": sorted(deleted_libs),
        "audit_passed": len(failures) == 0,
        "failures": failures,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
