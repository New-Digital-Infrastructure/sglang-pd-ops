#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# SGLang PD 分离生产级节点部署脚本（容器运行时无关：nerdctl / docker）
#
# 核心安全防线（全部在删除/替换任何现有容器之前完成）：
#   1. 受保护网段熔断（PROTECTED_CIDRS）：多源采集本机 IP（Fail-Closed，空列表即阻断），
#      同时校验目标节点与端点主机，覆盖十进制/十六进制/八进制 IPv4、IPv4-mapped IPv6 与 DNS。
#   2. 角色与网关模式强互斥校验（禁止同时定义 ROLE 与 GW_MODE）。
#   3. --dry-run 与 --stop 组合零破坏保证（绝不在预演时执行 rm -f）。
#   4. 严格 URL、协议、端口范围（1..65535）与 Bootstrap 端口语法校验。
#   5. 严格 MODEL_PATH 子树边界校验（防范路径穿越）。
#   6. Fail-Closed 镜像 Digest 强校验（通过标准 image inspect JSON，兼容 docker 本地构建
#      Image ID、Registry RepoDigests 与 nerdctl Target Digest，严拒 <none> 绕过）。
#   7. 先运行容器内无副作用 --dry-run 校验（失败时完整回显错误日志），通过后才替换旧容器。
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REL="$(cd "$SCRIPT_DIR/.." && pwd)"
RUNTIME="${CONTAINER_RUNTIME:-nerdctl}"
DIGEST_MANIFEST="${DIGEST_MANIFEST:-${REL}/manifests/IMAGE_DIGESTS.txt}"
PROTECTED_CIDRS="${PROTECTED_CIDRS:-}"

ENV_FILE=""
DRY_RUN=0
ACTION="start"
IMAGE_OVERRIDE=""
ALLOW_UNLISTED_IMAGE=0

usage() {
  cat >&2 <<EOF
用法:
  $0 --env <node.env> [--image-override <image:tag>] [--allow-unlisted-image] [--dry-run] [--stop]

可选环境变量:
  CONTAINER_RUNTIME     容器运行时命令（默认: nerdctl，可设为 docker）
  DIGEST_MANIFEST       镜像 Digest 锁定清单路径（默认: manifests/IMAGE_DIGESTS.txt）
  PROTECTED_CIDRS       受保护隔离网段，逗号分隔 CIDR（例如: 198.51.100.0/24,203.0.113.10/32）
  CONTAINER_PRIVILEGED  推理容器是否启用 --privileged（默认: true，设为 false 配合 CONTAINER_EXTRA_ARGS 使用最小权限）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env)
      [[ $# -ge 2 ]] || { echo "[错误] --env 缺少参数" >&2; exit 2; }
      ENV_FILE="$2"; shift 2 ;;
    --image-override)
      [[ $# -ge 2 ]] || { echo "[错误] --image-override 缺少参数" >&2; exit 2; }
      IMAGE_OVERRIDE="$2"; shift 2 ;;
    --allow-unlisted-image) ALLOW_UNLISTED_IMAGE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --stop) ACTION="stop"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "[错误] 未知参数: ${1}" >&2
      usage
      exit 2 ;;
  esac
done

[[ -n "$ENV_FILE" && -f "$ENV_FILE" ]] || { echo "[错误] 找不到配置文件: ${ENV_FILE}" >&2; exit 2; }

# 通用受保护网段深度检测（覆盖 CIDR、进制变形、IPv6 方括号/%zone、IPv4-mapped IPv6 与 DNS 解析）
check_host_not_protected() {
  local host_val="$1"
  local label="$2"
  [[ -z "$PROTECTED_CIDRS" ]] && return 0
  python3 -B - "$host_val" "$label" "$PROTECTED_CIDRS" <<'PYGUARD'
import ipaddress, socket, sys

raw_host, label, cidrs_raw = sys.argv[1].strip(), sys.argv[2], sys.argv[3].strip()
nets = []
for seg in cidrs_raw.split(","):
    seg = seg.strip()
    if not seg:
        continue
    try:
        nets.append(ipaddress.ip_network(seg, strict=False))
    except ValueError as exc:
        sys.stderr.write(f"[错误] PROTECTED_CIDRS 包含非法 CIDR '{seg}': {exc}\n")
        sys.exit(2)

def clean_host(h: str) -> str:
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    return h.strip()

def is_protected(ip_str: str) -> bool:
    s = clean_host(ip_str)
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for net in nets:
        if addr.version == net.version and addr in net:
            return True
    return False

host = clean_host(raw_host)
cands = [host]
try:
    cands.append(socket.inet_ntoa(socket.inet_aton(host)))
except OSError:
    pass
try:
    for info in socket.getaddrinfo(host, None):
        if info and len(info) >= 5 and info[4]:
            cands.append(info[4][0])
except OSError:
    pass

for cand in cands:
    if is_protected(cand):
        sys.stderr.write(
            f"[安全拦截] {label}='{raw_host}'（解析为 {cand}）命中受保护网段 PROTECTED_CIDRS，拒绝执行！\n"
        )
        sys.exit(99)
PYGUARD
}

# 多源采集本机 IP（Fail-Closed：若启用 PROTECTED_CIDRS 但无法采集到任何本机 IP，直接阻断）
collect_local_ips() {
  python3 -B - <<'PYIPS'
import re, socket, subprocess, sys

ips = set()

# 1. Linux iproute2
try:
    out = subprocess.check_output(["ip", "-o", "addr", "show"], universal_newlines=True, stderr=subprocess.DEVNULL)
    for m in re.finditer(r"\binet6?\s+([0-9a-fA-F:.]+)(?:%[A-Za-z0-9_.-]+)?/\d+", out):
        ips.add(m.group(1))
except Exception:
    pass

# 2. GNU hostname -I
if not ips:
    try:
        out = subprocess.check_output(["hostname", "-I"], universal_newlines=True, stderr=subprocess.DEVNULL)
        for tok in out.split():
            ips.add(tok)
    except Exception:
        pass

# 3. BSD / macOS ifconfig 回退
if not ips:
    try:
        out = subprocess.check_output(["ifconfig"], universal_newlines=True, stderr=subprocess.DEVNULL)
        for m in re.finditer(r"\binet6?\s+(?:addr:)?([0-9a-fA-F:.]+)(?:%[A-Za-z0-9_.-]+)?\b", out):
            ips.add(m.group(1))
    except Exception:
        pass

# 4. Python socket 回退
if not ips:
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            if info and len(info) >= 5 and info[4]:
                ips.add(info[4][0])
    except Exception:
        pass

for ip in sorted(ips):
    print(ip)
PYIPS
}

# 1. 检查本机 IP 是否落入受保护网段（Fail-Closed）
if [[ -n "$PROTECTED_CIDRS" ]]; then
  LOCAL_IPS="$(collect_local_ips || true)"
  if [[ -z "$LOCAL_IPS" ]]; then
    echo "[安全拦截] 已启用 PROTECTED_CIDRS，但无法采集本机 IP 列表，按 Fail-Closed 策略拒绝执行！" >&2
    exit 99
  fi
  while IFS= read -r hip; do
    [[ -n "$hip" ]] && check_host_not_protected "$hip" "本机地址"
  done <<< "$LOCAL_IPS"
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

if [[ -z "${CONTAINER_NAME:-}" ]]; then
  echo "[错误] 配置文件缺少必填变量 CONTAINER_NAME（未停止任何现有容器）" >&2
  exit 2
fi

# 2. 角色与网关模式强互斥校验
if [[ -n "${ROLE:-}" && -n "${GW_MODE:-}" ]]; then
  echo "[错误] 配置冲突：不可同时定义 ROLE='${ROLE}' 与 GW_MODE='${GW_MODE}'（未停止任何现有容器）" >&2
  exit 2
fi

# 3. --stop 路径：先判断 --dry-run，杜绝预演误删容器
if [[ "$ACTION" == "stop" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[DRY-RUN-STOP] ${RUNTIME} rm -f ${CONTAINER_NAME}"
    exit 0
  fi
  "$RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  echo "[已停止] ${CONTAINER_NAME}"
  exit 0
fi

# 4. 严格端口校验（1..5 位 ASCII 正整数，防 64 位整数回绕）
validate_port_val() {
  local pname="$1"
  local pval="$2"
  if [[ ! "$pval" =~ ^[0-9]{1,5}$ ]] || (( 10#$pval < 1 || 10#$pval > 65535 )); then
    echo "[错误] 端口参数 ${pname}='${pval}' 非法，必须为 1-65535 整数（未停止任何现有容器）" >&2
    exit 2
  fi
}

# 4.1 严格校验 SGLANG_HOST_IP 合法格式（IPv4/IPv6/数字 IP 或 RFC 主机名，禁止空白与非法符号）
validate_host_val() {
  local hval="$1"
  python3 -B - "$hval" <<'PYHOST'
import ipaddress, re, socket, sys

raw = sys.argv[1].strip()
if not raw or any(ch.isspace() for ch in raw):
    sys.stderr.write(f"[错误] SGLANG_HOST_IP 格式非法（含空白或为空）: '{raw}'（未停止任何现有容器）\n")
    sys.exit(2)
cleaned = raw[1:-1] if (raw.startswith("[") and raw.endswith("]")) else raw
cleaned_no_zone = cleaned.split("%", 1)[0]
ok = False
try:
    ipaddress.ip_address(cleaned_no_zone)
    ok = True
except ValueError:
    pass
if not ok:
    try:
        socket.inet_aton(cleaned_no_zone)
        ok = True
    except OSError:
        pass
if not ok and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", cleaned):
    ok = True
if not ok:
    sys.stderr.write(f"[错误] SGLANG_HOST_IP 非合法 IP 或主机名: '{raw}'（未停止任何现有容器）\n")
    sys.exit(2)
PYHOST
}

# 4.2 严格校验 MODEL_PATH 与宿主机挂载子树边界（防路径穿越）
validate_model_dir() {
  local host_dir="$1"
  local container_path="$2"
  local label="$3"
  python3 -B - "$host_dir" "$container_path" "$label" <<'PYMNT'
import os, posixpath, sys

host_dir, cpath, label = sys.argv[1], sys.argv[2], sys.argv[3]
if not cpath or any(ch.isspace() for ch in cpath):
    sys.stderr.write(f"[错误] {label} MODEL_PATH 非法: '{cpath}'（未停止任何现有容器）\n")
    sys.exit(2)
norm_c = posixpath.normpath(cpath)
if norm_c != "/models" and not norm_c.startswith("/models/"):
    sys.stderr.write(
        f"[错误] {label} MODEL_PATH='{cpath}'（规范化为 '{norm_c}'）必须位于 /models 挂载子树下（未停止任何现有容器）\n"
    )
    sys.exit(2)
rel = "" if norm_c == "/models" else norm_c[len("/models/"):]
base_abs = os.path.abspath(host_dir)
target_abs = os.path.abspath(os.path.join(base_abs, rel))
if target_abs != base_abs and not target_abs.startswith(base_abs + os.sep):
    sys.stderr.write(
        f"[错误] {label} MODEL_PATH 发生路径逃逸: '{cpath}' -> '{target_abs}'（未停止任何现有容器）\n"
    )
    sys.exit(2)
if not os.path.isdir(target_abs):
    sys.stderr.write(f"[错误] {label} 宿主机模型目录不存在: {target_abs}（未停止任何现有容器）\n")
    sys.exit(3)
PYMNT
}

# 5. Fail-Closed 镜像 Digest 强校验（通过标准 image inspect JSON，兼容 docker 与 nerdctl，严拒 <none>）
verify_local_image_digest() {
  local img="$1"
  if [[ ! -f "$DIGEST_MANIFEST" ]]; then
    if [[ "$ALLOW_UNLISTED_IMAGE" == "1" ]]; then
      "$RUNTIME" image inspect "$img" >/dev/null 2>&1 || {
        echo "[错误] 本地缺少镜像: ${img}（未停止任何现有容器）" >&2
        return 4
      }
      echo "[警告] 缺少摘要清单 ${DIGEST_MANIFEST}，因显式 --allow-unlisted-image 放行: ${img}" >&2
      return 0
    fi
    echo "[错误] 缺少镜像摘要清单: ${DIGEST_MANIFEST}，按 Fail-Closed 策略拒绝部署（未停止任何现有容器）" >&2
    return 4
  fi

  python3 -B - "$RUNTIME" "$DIGEST_MANIFEST" "$img" "$ALLOW_UNLISTED_IMAGE" <<'PYDIG'
import json, re, subprocess, sys

runtime, manifest_p, target_img, allow_unlisted = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
SHA_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

def norm_ref(ref: str) -> str:
    ref = ref.strip()
    if "@" in ref:
        ref = ref.split("@", 1)[0]
    for prefix in ("docker.io/library/", "docker.io/", "library/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
            break
    # 如果最后一段没有 tag，补齐 :latest
    last_slash = ref.rfind("/")
    if ":" not in ref[last_slash + 1:]:
        ref = ref + ":latest"
    return ref.lower()

target_norm = norm_ref(target_img)
expected = None
with open(manifest_p, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            sys.stderr.write(f"[错误] 摘要清单格式非法 ({manifest_p}:{lineno}): {line}\n")
            sys.exit(4)
        if norm_ref(parts[0]) == target_norm:
            cand = parts[1].strip().lower()
            if not SHA_RE.fullmatch(cand):
                sys.stderr.write(
                    f"[错误] 摘要清单中 {parts[0]} 的 Digest 非法（必须为 sha256:<64位十六进制>，禁止 <none>）: {parts[1]!r}（未停止任何现有容器）\n"
                )
                sys.exit(4)
            expected = cand
            break

if not expected:
    if allow_unlisted == "1":
        p_chk = subprocess.run([runtime, "image", "inspect", target_img], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if p_chk.returncode != 0:
            sys.stderr.write(f"[错误] 本地缺少镜像: {target_img}（未停止任何现有容器）\n")
            sys.exit(4)
        sys.stderr.write(f"[警告] 已显式启用 --allow-unlisted-image，跳过未登记镜像 Digest 校验: {target_img}\n")
        sys.exit(0)
    sys.stderr.write(
        f"[错误] 摘要清单 {manifest_p} 未登记目标镜像: {target_img}（如需临时放行请传 --allow-unlisted-image，未停止任何现有容器）\n"
    )
    sys.exit(4)

insp = subprocess.run([runtime, "image", "inspect", target_img], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
if insp.returncode != 0:
    sys.stderr.write(f"[错误] 本地缺少镜像或 inspect 失败: {target_img} ({insp.stderr.strip()})（未停止任何现有容器）\n")
    sys.exit(4)

try:
    objs = json.loads(insp.stdout)
except Exception as exc:
    sys.stderr.write(f"[错误] 解析 {runtime} image inspect JSON 失败: {exc}（未停止任何现有容器）\n")
    sys.exit(4)

found = set()
for obj in (objs if isinstance(objs, list) else [objs]):
    if not isinstance(obj, dict):
        continue
    # 1. Registry RepoDigests（docker / nerdctl pull/push 镜像）
    for rd in (obj.get("RepoDigests") or []):
        if isinstance(rd, str) and "@" in rd:
            d = rd.split("@", 1)[1].strip().lower()
            if SHA_RE.fullmatch(d):
                found.add(d)
    # 2. 本地镜像 Image ID（兼容本地 docker build 未 push 镜像）
    img_id = obj.get("Id")
    if isinstance(img_id, str):
        d = img_id.strip().lower()
        if SHA_RE.fullmatch(d):
            found.add(d)

# 3. nerdctl 本地 build 时，补充采集 containerd Target Digest（分离 stderr，严格过滤 <none>）
if expected not in found:
    fmt_p = subprocess.run(
        [runtime, "images", "--digests", "--format", "{{.Repository}}:{{.Tag}}\t{{.Digest}}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if fmt_p.returncode == 0:
        for raw in fmt_p.stdout.splitlines():
            if "\t" not in raw:
                continue
            ref_s, dig_s = raw.split("\t", 1)
            dig_l = dig_s.strip().lower()
            if norm_ref(ref_s) == target_norm and SHA_RE.fullmatch(dig_l):
                found.add(dig_l)

if expected not in found:
    sys.stderr.write(
        f"[错误] 镜像 Digest 校验失败: {target_img} 预期={expected} 实测={sorted(found)}（未停止任何现有容器）\n"
    )
    sys.exit(4)
PYDIG
}

# 6. 网关端点全语法 + 受保护网段校验
validate_gateway_endpoints() {
  python3 -B - "$PREFILL_ENDPOINTS" "$DECODE_ENDPOINTS" "$PROTECTED_CIDRS" <<'PYEP'
import ipaddress, re, socket, sys
from urllib.parse import urlsplit

p_raw, d_raw, cidrs_raw = sys.argv[1], sys.argv[2], sys.argv[3].strip()
nets = []
for seg in cidrs_raw.split(","):
    seg = seg.strip()
    if not seg:
        continue
    try:
        nets.append(ipaddress.ip_network(seg, strict=False))
    except ValueError as exc:
        sys.stderr.write(f"[错误] PROTECTED_CIDRS 包含非法 CIDR '{seg}': {exc}\n")
        sys.exit(2)

def check_protected(host: str, raw_item: str):
    if not nets:
        return
    h = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    h = h.split("%", 1)[0]
    cands = [h]
    try:
        cands.append(socket.inet_ntoa(socket.inet_aton(h)))
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(h, None):
            if info and len(info) >= 5 and info[4]:
                cands.append(info[4][0])
    except OSError:
        pass
    for cand in cands:
        cand_clean = cand.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(cand_clean)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        for net in nets:
            if addr.version == net.version and addr in net:
                sys.stderr.write(
                    f"[安全拦截] 端点主机 '{host}'（解析为 {addr}）命中受保护网段: '{raw_item}'\n"
                )
                sys.exit(99)

def validate_url(url: str, raw_item: str, kind: str):
    if not url or any(ch.isspace() for ch in url):
        sys.stderr.write(f"[错误] 非法的 {kind} 端点 URL: '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    try:
        u = urlsplit(url)
    except Exception as exc:
        sys.stderr.write(f"[错误] 无法解析 {kind} 端点 URL '{raw_item}': {exc}（未停止任何现有容器）\n")
        sys.exit(2)
    if u.scheme not in ("http", "https"):
        sys.stderr.write(f"[错误] {kind} 端点必须使用 http/https 协议: '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    if u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ("", "/"):
        sys.stderr.write(f"[错误] {kind} 端点不允许携带凭据、路径或查询参数: '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    host = u.hostname
    if not host or not re.fullmatch(r"[A-Za-z0-9._:-]+", host):
        sys.stderr.write(f"[错误] {kind} 端点主机非法: '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    try:
        port = u.port
    except ValueError:
        sys.stderr.write(f"[错误] {kind} 端点端口超出合法范围 (1-65535): '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    if port is None or not (1 <= port <= 65535):
        sys.stderr.write(f"[错误] {kind} 端点必须显式指定合法端口 (1-65535): '{raw_item}'（未停止任何现有容器）\n")
        sys.exit(2)
    check_protected(host, raw_item)

p_cnt = 0
for seg in p_raw.split(","):
    item = seg.strip()
    if not item:
        continue
    if "|" in item:
        if item.count("|") != 1:
            sys.stderr.write(f"[错误] Prefill 端点包含多个 '|' 分隔符: '{item}'（未停止任何现有容器）\n")
            sys.exit(2)
        url, bs = [x.strip() for x in item.split("|", 1)]
        bs = bs or "8999"
    else:
        url, bs = item, "8999"
    validate_url(url, item, "Prefill")
    if not re.fullmatch(r"[0-9]{1,5}", bs) or not (1 <= int(bs) <= 65535):
        sys.stderr.write(f"[错误] Prefill Bootstrap 端口非法 (需 1-65535): '{bs}'（未停止任何现有容器）\n")
        sys.exit(2)
    p_cnt += 1

d_cnt = 0
for seg in d_raw.split(","):
    item = seg.strip()
    if not item:
        continue
    if "|" in item:
        sys.stderr.write(f"[错误] Decode 端点不应包含 '|': '{item}'（未停止任何现有容器）\n")
        sys.exit(2)
    validate_url(item, item, "Decode")
    d_cnt += 1

if p_cnt <= 0 or d_cnt <= 0:
    sys.stderr.write(f"[错误] 至少需要 1 个有效 Prefill 端点与 1 个有效 Decode 端点（P={p_cnt}, D={d_cnt}，未停止任何现有容器）\n")
    sys.exit(2)
PYEP
}

# 安全解析 CONTAINER_EXTRA_ARGS（命令替换严格传播语法错误、免疫 globbing、兼容 Bash 3.2 空数组）
EXTRA_RUN_ARGS=()
if [[ -n "${CONTAINER_EXTRA_ARGS:-}" ]]; then
  EXTRA_RUN_B64="$(
    python3 -B -c '
import base64, shlex, sys
try:
    toks = shlex.split(sys.argv[1])
except ValueError as exc:
    sys.stderr.write(f"[错误] CONTAINER_EXTRA_ARGS 引号语法非法: {exc}\n")
    sys.exit(2)
for t in toks:
    print(base64.b64encode(t.encode("utf-8")).decode("ascii"))
' "$CONTAINER_EXTRA_ARGS"
  )"
  if [[ -n "$EXTRA_RUN_B64" ]]; then
    while IFS= read -r b64tok; do
      [[ -z "$b64tok" ]] && continue
      tok="$(python3 -B -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$b64tok")"
      EXTRA_RUN_ARGS+=("$tok")
    done <<< "$EXTRA_RUN_B64"
  fi
fi

RESTART_POLICY="${RESTART_POLICY:-always}"
RESTART_ARGS=()
if [[ "$RESTART_POLICY" != "no" ]]; then
  RESTART_ARGS=(--restart "$RESTART_POLICY")
fi
LOG_MAX_SIZE="${LOG_MAX_SIZE:-200m}"
LOG_MAX_FILE="${LOG_MAX_FILE:-5}"
LOG_ARGS=(--log-driver json-file --log-opt "max-size=${LOG_MAX_SIZE}" --log-opt "max-file=${LOG_MAX_FILE}")

run_preflight_dry_run() {
  local img="$1"
  shift
  local dry_out=""
  if ! dry_out="$("$RUNTIME" run --rm --network host --ipc host "$@" "$img" --dry-run 2>&1)"; then
    echo "[错误] 容器启动前 --dry-run 自检失败（未停止任何现有容器）：" >&2
    printf '%s\n' "$dry_out" >&2
    exit 1
  fi
}

# ==============================================================================
# 分支 A：网关部署（GW_MODE=1p1d | pool）
# ==============================================================================
if [[ -n "${GW_MODE:-}" ]]; then
  if [[ "$GW_MODE" != "1p1d" && "$GW_MODE" != "pool" ]]; then
    echo "[错误] 非法的 GW_MODE='${GW_MODE}'，仅支持 1p1d 或 pool（未停止任何现有容器）" >&2
    exit 2
  fi
  for req_var in PREFILL_ENDPOINTS DECODE_ENDPOINTS LOG_DIR; do
    if [[ -z "${!req_var:-}" ]]; then
      echo "[错误] 网关配置缺少必填变量 ${req_var}（未停止任何现有容器）" >&2
      exit 2
    fi
  done

  validate_gateway_endpoints

  IMG="${IMAGE_OVERRIDE:-${GW_IMAGE_TAG:-}}"
  [[ -n "$IMG" ]] || { echo "[错误] 必须设置 GW_IMAGE_TAG 或 --image-override" >&2; exit 2; }
  verify_local_image_digest "$IMG"

  if [[ -z "${GW_PORT:-}" ]]; then
    if [[ "$GW_MODE" == "pool" ]]; then GW_PORT="18080"; else GW_PORT="18074"; fi
  fi
  validate_port_val "GW_PORT" "$GW_PORT"

  ENV_ARGS=(
    -e "GW_MODE=${GW_MODE}"
    -e "GW_PORT=${GW_PORT}"
    -e "PREFILL_ENDPOINTS=${PREFILL_ENDPOINTS}"
    -e "DECODE_ENDPOINTS=${DECODE_ENDPOINTS}"
    -e "GW_LOG_DIR=/var/log/sglang-pd-gw"
  )
  GW_OPTIONAL_ENVS=(
    ROUTER_POLICY
    PREFILL_POLICY
    DECODE_POLICY
    BALANCE_ABS_THRESHOLD
    BALANCE_REL_THRESHOLD
    MAX_CONCURRENT_REQUESTS
  )
  for v in "${GW_OPTIONAL_ENVS[@]}"; do
    if [[ -n "${!v:-}" ]]; then
      ENV_ARGS+=(-e "${v}=${!v}")
    fi
  done

  MOUNT_ARGS=(-v "${LOG_DIR}:/var/log/sglang-pd-gw")

  if [[ "$GW_MODE" == "pool" ]]; then
    [[ -n "${MODEL_HOST_DIR:-}" && -n "${MODEL_PATH:-}" ]] || {
      echo "[错误] Pool 模式必须设置 MODEL_HOST_DIR 与 MODEL_PATH（未停止任何现有容器）" >&2
      exit 2
    }
    validate_model_dir "$MODEL_HOST_DIR" "$MODEL_PATH" "Pool 模式"
    GW_PROM_PORT_EFF="${GW_PROM_PORT:-29080}"
    validate_port_val "GW_PROM_PORT" "$GW_PROM_PORT_EFF"
    ENV_ARGS+=(-e "GW_PROM_PORT=${GW_PROM_PORT_EFF}" -e "MODEL_PATH=${MODEL_PATH}")
    MOUNT_ARGS+=(-v "${MODEL_HOST_DIR}:/models:ro")
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[DRY-RUN-IMAGE] ${IMG}" >&2
    echo "[DRY-RUN-MOUNTS] ${MOUNT_ARGS[*]}" >&2
    "$RUNTIME" run --rm --network host --ipc host "${ENV_ARGS[@]}" "$IMG" --dry-run
    exit 0
  fi

  run_preflight_dry_run "$IMG" "${ENV_ARGS[@]}"

  mkdir -p "$LOG_DIR"
  "$RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  "$RUNTIME" run -d --name "$CONTAINER_NAME" \
    ${RESTART_ARGS[@]+"${RESTART_ARGS[@]}"} "${LOG_ARGS[@]}" \
    --network host --ipc host \
    ${EXTRA_RUN_ARGS[@]+"${EXTRA_RUN_ARGS[@]}"} \
    "${ENV_ARGS[@]}" "${MOUNT_ARGS[@]}" "$IMG"
  echo "[启动完成] 网关容器 ${CONTAINER_NAME} (镜像=${IMG}, 模式=${GW_MODE}, 端口=${GW_PORT})"
  exit 0
fi

# ==============================================================================
# 分支 B：推理节点部署（ROLE=prefill | decode）
# ==============================================================================
for req_var in ROLE SGLANG_HOST_IP MODEL_HOST_DIR MODEL_PATH CACHE_DIR LOG_DIR; do
  if [[ -z "${!req_var:-}" ]]; then
    echo "[错误] 推理节点配置缺少必填变量: ${req_var}（未停止任何现有容器）" >&2
    exit 2
  fi
done

if [[ "$ROLE" != "prefill" && "$ROLE" != "decode" ]]; then
  echo "[错误] 非法的 ROLE='${ROLE}'，仅支持 prefill 或 decode（未停止任何现有容器）" >&2
  exit 2
fi

validate_host_val "$SGLANG_HOST_IP"
check_host_not_protected "$SGLANG_HOST_IP" "SGLANG_HOST_IP"
for opt_port_var in SRV_PORT NCCL_PORT BOOTSTRAP_PORT; do
  if [[ -n "${!opt_port_var:-}" ]]; then
    validate_port_val "$opt_port_var" "${!opt_port_var}"
  fi
done

IMG="${IMAGE_OVERRIDE:-${IMAGE_TAG:-}}"
[[ -n "$IMG" ]] || { echo "[错误] 必须设置 IMAGE_TAG 或 --image-override" >&2; exit 2; }
validate_model_dir "$MODEL_HOST_DIR" "$MODEL_PATH" "推理节点"
verify_local_image_digest "$IMG"

ENV_ARGS=(
  -e "ROLE=${ROLE}"
  -e "SGLANG_HOST_IP=${SGLANG_HOST_IP}"
)
MOUNT_ARGS=(
  -v "${MODEL_HOST_DIR}:/models:ro"
  -v "${CACHE_DIR}:/root/.cache"
  -v "${LOG_DIR}:/var/log/sglang-pd"
)

if [[ "$ROLE" == "prefill" ]]; then
  ENV_ARGS+=(-e "ENABLE_RADIX_CACHE=${ENABLE_RADIX_CACHE:-true}")
fi

# 完整透传外置通信、角色覆写、自检与运行时钩子变量
OPTIONAL_ENVS=(
  CUDA_VISIBLE_DEVICES
  GLOO_SOCKET_IFNAME
  NCCL_SOCKET_IFNAME
  NCCL_IB_HCA
  NCCL_IB_GID_INDEX
  NCCL_IB_TC
  NCCL_DEBUG
  NCCL_PORT
  MOONCAKE_PROTOCOL
  MC_GID_INDEX
  MC_MTU
  DISAGG_BACKEND
  DISAGG_IB_DEVICE
  SGLANG_DISAGG_PREFILL_EARLY_SEND_CACHED_PREFIX
  SGLANG_DISAGGREGATION_QUEUE_SIZE
  SGLANG_DISAGGREGATION_THREAD_POOL_SIZE
  DECODE_DISABLE_RADIX_CACHE
  MODEL_PATH
  SERVED_MODEL_NAME
  SRV_PORT
  BOOTSTRAP_PORT
  TP_SIZE
  DP_SIZE
  EP_SIZE
  MEM_FRACTION_STATIC
  CHUNKED_PREFILL_SIZE
  MAX_PREFILL_TOKENS
  DISABLE_OVERLAP_SCHEDULE
  EXTRA_SERVER_ARGS
  RUNTIME_ENV_SETUP_SCRIPT
  ROLE_ENV_FILE
  INTEGRITY_MANIFEST
  SKIP_SELF_CHECK
  OPS_ROOT
)
for v in "${OPTIONAL_ENVS[@]}"; do
  if [[ -n "${!v:-}" ]]; then
    ENV_ARGS+=(-e "${v}=${!v}")
  fi
done

PRIV_ARGS=()
if [[ "${CONTAINER_PRIVILEGED:-true}" == "true" ]]; then
  PRIV_ARGS=(--privileged)
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[DRY-RUN-IMAGE] ${IMG}" >&2
  echo "[DRY-RUN-MOUNTS] ${MOUNT_ARGS[*]}" >&2
  "$RUNTIME" run --rm --network host --ipc host "${ENV_ARGS[@]}" "$IMG" --dry-run
  exit 0
fi

run_preflight_dry_run "$IMG" "${ENV_ARGS[@]}"

mkdir -p "$CACHE_DIR" "$LOG_DIR"
"$RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
"$RUNTIME" run -d --name "$CONTAINER_NAME" \
  ${RESTART_ARGS[@]+"${RESTART_ARGS[@]}"} "${LOG_ARGS[@]}" \
  --network host --ipc host \
  ${PRIV_ARGS[@]+"${PRIV_ARGS[@]}"} \
  ${EXTRA_RUN_ARGS[@]+"${EXTRA_RUN_ARGS[@]}"} \
  "${ENV_ARGS[@]}" "${MOUNT_ARGS[@]}" "$IMG"
echo "[启动完成] 推理容器 ${CONTAINER_NAME} (角色=${ROLE}, 镜像=${IMG})"
