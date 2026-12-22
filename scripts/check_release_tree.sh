#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# 发布目录双向完整性核验脚本（支持生成清单与正向/反向双重审计）
#
# 1. 正向校验：校验 manifests/SHA256SUMS.manifest 内所有受控文件 SHA256 精确匹配
#    （强制 64 位十六进制格式、禁止重复条目）。
# 2. 反向检测：扫描受控子目录（默认 build configs scripts docs manifests），
#    包含顶层符号链接检测；一旦发现未登记的多余文件、未授权脚本或符号链接即非零退出。
#
# 用法:
#   生成清单: $0 --generate [--root <dir>] [--manifest <path>]
#   双向审计: $0 [--root <dir>] [--manifest <path>]
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST=""
GENERATE=0
TRACKED_DIRS="${TRACKED_DIRS:-build configs scripts docs manifests}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      [[ $# -ge 2 ]] || { echo "[错误] --root 缺少目录参数" >&2; exit 2; }
      ROOT="$2"; shift 2 ;;
    --manifest)
      [[ $# -ge 2 ]] || { echo "[错误] --manifest 缺少路径参数" >&2; exit 2; }
      MANIFEST="$2"; shift 2 ;;
    --generate) GENERATE=1; shift ;;
    -h|--help)
      echo "用法: $0 [--generate] [--root <dir>] [--manifest <path>]" >&2
      exit 0 ;;
    *) echo "[错误] 未知参数: ${1}" >&2; exit 2 ;;
  esac
done

MANIFEST="${MANIFEST:-${ROOT}/manifests/SHA256SUMS.manifest}"

python3 -B - "$ROOT" "$MANIFEST" "$GENERATE" "$TRACKED_DIRS" <<'PYTREE'
import hashlib, os, re, sys

root = os.path.abspath(sys.argv[1])
manifest_p = os.path.abspath(sys.argv[2])
generate = sys.argv[3] == "1"
tracked_dirs = [d for d in sys.argv[4].split() if d]
manifest_rel = os.path.relpath(manifest_p, root).replace(os.sep, "/")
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

def scan_actual():
    files = set()
    symlinks = set()
    for top in tracked_dirs:
        tdir = os.path.join(root, top)
        if os.path.islink(tdir):
            symlinks.add(os.path.relpath(tdir, root).replace(os.sep, "/"))
            continue
        if not os.path.isdir(tdir):
            continue
        for dp, dirs, fns in os.walk(tdir):
            for dn in list(dirs):
                dpath = os.path.join(dp, dn)
                if os.path.islink(dpath):
                    symlinks.add(os.path.relpath(dpath, root).replace(os.sep, "/"))
                    dirs.remove(dn)
            for fn in fns:
                fpath = os.path.join(dp, fn)
                rel = os.path.relpath(fpath, root).replace(os.sep, "/")
                if rel == manifest_rel:
                    continue
                if os.path.islink(fpath):
                    symlinks.add(rel)
                else:
                    files.add(rel)
    return files, symlinks

actual_files, actual_links = scan_actual()

if generate:
    if actual_links:
        sys.stderr.write("[拒绝生成] 受控目录中存在符号链接，请清理后再封存:\n  " + "\n  ".join(sorted(actual_links)) + "\n")
        sys.exit(3)
    os.makedirs(os.path.dirname(manifest_p), exist_ok=True)
    with open(manifest_p, "w", encoding="utf-8") as f:
        for rel in sorted(actual_files):
            digest = sha256_file(os.path.join(root, rel))
            f.write(f"{digest}  {rel}\n")
    print(f"MANIFEST_GENERATED files={len(actual_files)} path={manifest_p}")
    sys.exit(0)

if not os.path.isfile(manifest_p):
    sys.stderr.write(f"[错误] 缺少静态发布清单: {manifest_p}\n")
    sys.exit(2)

expected = {}
with open(manifest_p, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            sys.stderr.write(f"[错误] 清单格式非法 (行 {lineno}): {raw}")
            sys.exit(2)
        dig = parts[0].strip().lower()
        rel_p = parts[1].lstrip("*").strip()
        if not HEX64_RE.fullmatch(dig):
            sys.stderr.write(f"[错误] 清单 SHA256 格式非法 (行 {lineno}): {dig!r}\n")
            sys.exit(2)
        if rel_p in expected:
            sys.stderr.write(f"[错误] 清单存在重复路径条目 (行 {lineno}): {rel_p}\n")
            sys.exit(2)
        expected[rel_p] = dig

missing = sorted(set(expected) - actual_files)
extra = sorted((actual_files | actual_links) - set(expected))
mismatched = []
for rel in sorted(set(expected) & actual_files):
    got = sha256_file(os.path.join(root, rel))
    if got != expected[rel]:
        mismatched.append(f"{rel} (expected={expected[rel]}, actual={got})")

if missing:
    sys.stderr.write("[目录缺失告警] 清单受控文件缺失:\n  " + "\n  ".join(missing) + "\n")
if extra:
    sys.stderr.write("[目录污染告警] 检测到未登记的多余文件或符号链接:\n  " + "\n  ".join(extra) + "\n")
if mismatched:
    sys.stderr.write("[完整性篡改告警] SHA256 不匹配:\n  " + "\n  ".join(mismatched) + "\n")

if missing or extra or mismatched:
    sys.exit(3)

print(f"RELEASE_TREE_BIDIRECTIONAL_OK tracked={len(expected)} untracked=0")
PYTREE
