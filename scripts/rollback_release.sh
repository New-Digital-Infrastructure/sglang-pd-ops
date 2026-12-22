#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# SGLang PD 分离通用安全回滚脚本（支持单机回滚与 1P1D 整组编排回滚）
#
# 安全设计原则：
#   1. 零中断预检优先：在停止任何现网容器之前，强制核验本机及远端目标镜像 Digest、
#      配置文件、模型路径与无副作用 --dry-run。
#   2. 防 SSH 选项注入与命令注入：拒绝 `-` 开头或含空白的远端主机名，使用 `ssh ... --`
#      并用 `printf '%q'` 严格转义所有远端参数。
#   3. 远端受保护网段熔断：发起 SSH 前先校验远端主机不落入 PROTECTED_CIDRS，
#      并将 PROTECTED_CIDRS / CONTAINER_RUNTIME 安全透传至远端 deploy_node.sh。
#   4. 切换顺序与 OPERATIONS.md 一致：Decode -> Prefill -> Gateway。
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REL="$(cd "$SCRIPT_DIR/.." && pwd)"
DEPLOY_SH="$SCRIPT_DIR/deploy_node.sh"
RUNTIME="${CONTAINER_RUNTIME:-nerdctl}"
export DIGEST_MANIFEST="${DIGEST_MANIFEST:-${REL}/manifests/IMAGE_DIGESTS.txt}"
export PROTECTED_CIDRS="${PROTECTED_CIDRS:-}"

MODE=""
ENV_FILE=""
TARGET_IMAGE=""
GW_ENV_FILE=""
TARGET_GW_IMAGE=""
REMOTE_D_HOST=""
REMOTE_D_ENV=""
REMOTE_REL_DIR="$REL"
REMOTE_DIGEST_MANIFEST=""
DRY_RUN=0
WAIT_TIMEOUT_SECS="${WAIT_TIMEOUT_SECS:-1800}"
HEALTH_URL=""

usage() {
  cat >&2 <<EOF
用法:
  单机回滚:
    $0 --env <node.env> --target-image <image:tag> [--health-url <http://host:port>] [--wait-timeout-secs 1800] [--dry-run]

  1P1D 整组编排回滚（远端 SSH Decode -> 本机 Prefill -> 本机 Gateway）:
    $0 --env <p.env> --target-image <infer_img:tag> \\
       --gw-env <gw.env> --target-gw-image <gw_img:tag> \\
       --remote-d-host <user@host> --remote-d-env <remote_d.env> \\
       [--remote-rel-dir <path>] [--remote-digest-manifest <path>] \\
       [--health-url <http://host:port>] [--wait-timeout-secs 1800] [--dry-run]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) [[ $# -ge 2 ]] || { usage; exit 2; }; ENV_FILE="$2"; shift 2 ;;
    --target-image) [[ $# -ge 2 ]] || { usage; exit 2; }; TARGET_IMAGE="$2"; shift 2 ;;
    --gw-env) [[ $# -ge 2 ]] || { usage; exit 2; }; GW_ENV_FILE="$2"; shift 2 ;;
    --target-gw-image) [[ $# -ge 2 ]] || { usage; exit 2; }; TARGET_GW_IMAGE="$2"; shift 2 ;;
    --remote-d-host) [[ $# -ge 2 ]] || { usage; exit 2; }; REMOTE_D_HOST="$2"; shift 2 ;;
    --remote-d-env) [[ $# -ge 2 ]] || { usage; exit 2; }; REMOTE_D_ENV="$2"; shift 2 ;;
    --remote-rel-dir) [[ $# -ge 2 ]] || { usage; exit 2; }; REMOTE_REL_DIR="$2"; shift 2 ;;
    --remote-digest-manifest) [[ $# -ge 2 ]] || { usage; exit 2; }; REMOTE_DIGEST_MANIFEST="$2"; shift 2 ;;
    --health-url) [[ $# -ge 2 ]] || { usage; exit 2; }; HEALTH_URL="$2"; shift 2 ;;
    --wait-timeout-secs) [[ $# -ge 2 ]] || { usage; exit 2; }; WAIT_TIMEOUT_SECS="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[错误] 未知参数: ${1}" >&2; usage; exit 2 ;;
  esac
done

[[ -n "$ENV_FILE" && -f "$ENV_FILE" ]] || { echo "[错误] 找不到配置文件: ${ENV_FILE}" >&2; exit 2; }
[[ -n "$TARGET_IMAGE" ]] || { echo "[错误] 必须指定 --target-image" >&2; exit 2; }
if [[ ! "$WAIT_TIMEOUT_SECS" =~ ^[1-9][0-9]*$ ]]; then
  echo "[错误] --wait-timeout-secs 必须为正整数: '${WAIT_TIMEOUT_SECS}'" >&2
  exit 2
fi

if [[ -n "$GW_ENV_FILE" || -n "$TARGET_GW_IMAGE" || -n "$REMOTE_D_HOST" || -n "$REMOTE_D_ENV" ]]; then
  MODE="pair"
  [[ -n "$GW_ENV_FILE" && -f "$GW_ENV_FILE" ]] || { echo "[错误] 整组回滚缺少有效 --gw-env" >&2; exit 2; }
  [[ -n "$TARGET_GW_IMAGE" ]] || { echo "[错误] 整组回滚必须指定 --target-gw-image" >&2; exit 2; }
  [[ -n "$REMOTE_D_HOST" && -n "$REMOTE_D_ENV" ]] || { echo "[错误] 整组回滚必须同时指定 --remote-d-host 与 --remote-d-env" >&2; exit 2; }
else
  MODE="single"
fi

# 校验 SSH 目标格式（防选项注入与空白注入）及 PROTECTED_CIDRS 熔断
validate_remote_host() {
  local spec="$1"
  python3 -B - "$spec" "$PROTECTED_CIDRS" <<'PYREM'
import ipaddress, re, socket, sys

spec, cidrs_raw = sys.argv[1], sys.argv[2].strip()
if not spec or spec.startswith("-") or any(ch.isspace() for ch in spec):
    sys.stderr.write(f"[安全拦截] 非法的 --remote-d-host（禁止以 '-' 开头或含空白字符）: '{spec}'\n")
    sys.exit(2)
host_only = spec.rsplit("@", 1)[-1]
if not host_only or not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", host_only):
    sys.stderr.write(f"[安全拦截] --remote-d-host 主机部分格式非法: '{spec}'\n")
    sys.exit(2)

if not cidrs_raw:
    sys.exit(0)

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

h = host_only[1:-1] if (host_only.startswith("[") and host_only.endswith("]")) else host_only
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
    try:
        addr = ipaddress.ip_address(cand.split("%", 1)[0])
    except ValueError:
        continue
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for net in nets:
        if addr.version == net.version and addr in net:
            sys.stderr.write(
                f"[安全拦截] --remote-d-host='{spec}'（解析为 {addr}）命中受保护网段 PROTECTED_CIDRS，拒绝发起 SSH！\n"
            )
            sys.exit(99)
PYREM
}

# 构造严格转义的远端命令（彻底杜绝单引号/元字符命令注入）
build_remote_cmd() {
  local is_dry="$1"
  local q_rt q_prot q_script q_env q_img q_dig
  printf -v q_rt '%q' "$RUNTIME"
  printf -v q_prot '%q' "$PROTECTED_CIDRS"
  printf -v q_script '%q' "${REMOTE_REL_DIR}/scripts/deploy_node.sh"
  printf -v q_env '%q' "$REMOTE_D_ENV"
  printf -v q_img '%q' "$TARGET_IMAGE"
  local cmd="CONTAINER_RUNTIME=${q_rt} PROTECTED_CIDRS=${q_prot}"
  if [[ -n "$REMOTE_DIGEST_MANIFEST" ]]; then
    printf -v q_dig '%q' "$REMOTE_DIGEST_MANIFEST"
    cmd+=" DIGEST_MANIFEST=${q_dig}"
  fi
  cmd+=" bash ${q_script} --env ${q_env} --image-override ${q_img}"
  if [[ "$is_dry" == "1" ]]; then
    cmd+=" --dry-run"
  fi
  printf '%s' "$cmd"
}

if [[ "$MODE" == "pair" ]]; then
  validate_remote_host "$REMOTE_D_HOST"
fi

echo "[阶段 1/3] 开始全链路无副作用回滚预检（模式=${MODE}）..."

# 本机主节点预检（含 Digest 强校验 + 容器内 dry-run）
bash "$DEPLOY_SH" --env "$ENV_FILE" --image-override "$TARGET_IMAGE" --dry-run

if [[ "$MODE" == "pair" ]]; then
  # 本机网关预检
  bash "$DEPLOY_SH" --env "$GW_ENV_FILE" --image-override "$TARGET_GW_IMAGE" --dry-run
  # 远端 D 节点预检（严格转义 + `--` 防选项注入 + 透传 PROTECTED_CIDRS）
  REMOTE_DRY_CMD="$(build_remote_cmd 1)"
  ssh -q -o BatchMode=yes -o ConnectTimeout=10 -- "$REMOTE_D_HOST" "$REMOTE_DRY_CMD"
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[DRY-RUN 通过] 所有节点回滚前置检查均已通过，未停止或修改任何运行中容器。"
  exit 0
fi

echo "[阶段 2/3] 预检全部通过，按 Decode -> Prefill -> Gateway 顺序执行受控切换..."
if [[ "$MODE" == "pair" ]]; then
  REMOTE_RUN_CMD="$(build_remote_cmd 0)"
  ssh -q -o BatchMode=yes -o ConnectTimeout=10 -- "$REMOTE_D_HOST" "$REMOTE_RUN_CMD"
fi

bash "$DEPLOY_SH" --env "$ENV_FILE" --image-override "$TARGET_IMAGE"

if [[ "$MODE" == "pair" ]]; then
  bash "$DEPLOY_SH" --env "$GW_ENV_FILE" --image-override "$TARGET_GW_IMAGE"
fi

if [[ -n "$HEALTH_URL" ]]; then
  HEALTH_BASE="${HEALTH_URL%/}"
  echo "[阶段 3/3] 等待健康端点就绪 (${HEALTH_BASE}/health，超时 ${WAIT_TIMEOUT_SECS}s)..."
  DEADLINE=$(( $(date +%s) + WAIT_TIMEOUT_SECS ))
  while true; do
    CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${HEALTH_BASE}/health" || true)"
    if [[ "$CODE" == "200" ]]; then
      echo "[回滚成功] 健康端点返回 HTTP 200。"
      break
    fi
    if (( $(date +%s) >= DEADLINE )); then
      echo "[回滚超时] 在 ${WAIT_TIMEOUT_SECS}s 内未等到 HTTP 200（最后状态码: ${CODE:-000}）" >&2
      exit 5
    fi
    sleep 5
  done
else
  echo "[回滚切换完成] 如需自动探测健康状态，可追加 --health-url 参数或执行 scripts/health_check.sh。"
fi
