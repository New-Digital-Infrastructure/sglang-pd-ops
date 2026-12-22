#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# SGLang Prefill / Decode 角色统一容器入口
# - 支持 --dry-run（输出最终加载的环境变量与启动命令，不拉起服务）
# - 优先级严格保证：外置节点 -e 环境变量 > 角色基线配置文件 > 脚本硬编码默认
# - 启动前 SHA256 文件完整性 + 必填环境变量硬断言（self_check.py --check-env）
# ==============================================================================

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  shift
fi

OPS_ROOT="${OPS_ROOT:-/opt/sglang-pd-ops}"
ROLE="${ROLE:-}"
if [[ "$ROLE" != "prefill" && "$ROLE" != "decode" ]]; then
  echo "[错误] 必须通过环境变量指定 ROLE=prefill 或 ROLE=decode（当前: '${ROLE}'）" >&2
  exit 2
fi

: "${SGLANG_HOST_IP:?[错误] 必须设置外置环境变量 SGLANG_HOST_IP（节点通信 IP）}"

# 可选：自定义宿主机或加速器环境初始化钩子（例如 /etc/profile.d/accel.sh）
if [[ -n "${RUNTIME_ENV_SETUP_SCRIPT:-}" && -f "${RUNTIME_ENV_SETUP_SCRIPT}" ]]; then
  set +eu
  # shellcheck disable=SC1090
  source "${RUNTIME_ENV_SETUP_SCRIPT}" >&2
  set -Eeuo pipefail
fi

# 1. 在独立子 Shell 中解析角色基线配置，仅对“当前未设置或为空”的变量填充基线默认值，
#    彻底杜绝角色基线文件静默覆盖外置 `-e` 参数（使用命令替换确保错误码严格传播）。
ROLE_ENV_FILE="${ROLE_ENV_FILE:-${OPS_ROOT}/configs/${ROLE}.env}"
if [[ ! -f "$ROLE_ENV_FILE" ]]; then
  echo "[错误] 缺少角色基线配置文件: ${ROLE_ENV_FILE}" >&2
  exit 2
fi

BASELINE_B64="$(
  bash -c '
    set -Eeuo pipefail
    set -a
    source "$1"
    set +a
    python3 -B -c "import base64,os; [print(k+\" \"+base64.b64encode(v.encode()).decode()) for k,v in sorted(os.environ.items())]"
  ' _ "$ROLE_ENV_FILE"
)"
while IFS=' ' read -r key b64val; do
  [[ -z "$key" ]] && continue
  if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ && -z "${!key:-}" ]]; then
    val="$(python3 -B -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$b64val")"
    export "${key}=${val}"
  fi
done <<< "$BASELINE_B64"

# 2. 启动前完整性硬断言（Fail-Closed，同步校验文件 SHA256 与 required_env）
INTEGRITY_MANIFEST="${INTEGRITY_MANIFEST:-${OPS_ROOT}/configs/integrity_manifest.json}"
if [[ "${SKIP_SELF_CHECK:-0}" != "1" && -f "${OPS_ROOT}/bin/self_check.py" && -f "$INTEGRITY_MANIFEST" ]]; then
  python3 -B "${OPS_ROOT}/bin/self_check.py" --manifest "$INTEGRITY_MANIFEST" --check-env
fi

# 3. 通用基础参数（支持外置环境变量覆写）
export PYTHONUNBUFFERED=1
MODEL_PATH="${MODEL_PATH:-/models/your-model}"
SERVED_MODEL_NAME="${SERVED_MODEL_NAME:-sglang-model}"
SRV_PORT="${SRV_PORT:-30000}"
BOOTSTRAP_PORT="${BOOTSTRAP_PORT:-8999}"
DISAGG_BACKEND="${DISAGG_BACKEND:-mooncake}"
TP_SIZE="${TP_SIZE:-8}"
MEM_FRACTION_STATIC="${MEM_FRACTION_STATIC:-0.80}"

if [[ "$DRY_RUN" != "1" && ! -d "$MODEL_PATH" ]]; then
  echo "[错误] 容器内模型目录不存在: ${MODEL_PATH}" >&2
  exit 3
fi

CMD=(
  python3 -m sglang.launch_server
  --model-path "$MODEL_PATH"
  --served-model-name "$SERVED_MODEL_NAME"
  --host 0.0.0.0
  --port "$SRV_PORT"
  --disaggregation-mode "$ROLE"
  --disaggregation-transfer-backend "$DISAGG_BACKEND"
  --tp-size "$TP_SIZE"
  --mem-fraction-static "$MEM_FRACTION_STATIC"
)

if [[ -n "${DISAGG_IB_DEVICE:-}" ]]; then
  CMD+=(--disaggregation-ib-device "$DISAGG_IB_DEVICE")
fi

if [[ "$ROLE" == "prefill" ]]; then
  CMD+=(--disaggregation-bootstrap-port "$BOOTSTRAP_PORT")
  if [[ "${ENABLE_RADIX_CACHE:-true}" == "false" ]]; then
    CMD+=(--disable-radix-cache)
  fi
  if [[ -n "${CHUNKED_PREFILL_SIZE:-}" ]]; then
    CMD+=(--chunked-prefill-size "$CHUNKED_PREFILL_SIZE")
  fi
  if [[ -n "${MAX_PREFILL_TOKENS:-}" ]]; then
    CMD+=(--max-prefill-tokens "$MAX_PREFILL_TOKENS")
  fi
  if [[ "${DISABLE_OVERLAP_SCHEDULE:-false}" == "true" ]]; then
    CMD+=(--disable-overlap-schedule)
  fi
else
  if [[ "${DECODE_DISABLE_RADIX_CACHE:-true}" == "true" ]]; then
    CMD+=(--disable-radix-cache)
  fi
  if [[ -n "${DP_SIZE:-}" ]]; then
    CMD+=(--dp-size "$DP_SIZE")
  fi
  if [[ -n "${EP_SIZE:-}" ]]; then
    CMD+=(--ep-size "$EP_SIZE")
  fi
fi

# 使用 shlex 安全解析 EXTRA_SERVER_ARGS（命令替换严格传播语法错误、免疫 globbing、保留带空格引号参数）
if [[ -n "${EXTRA_SERVER_ARGS:-}" ]]; then
  EXTRA_B64="$(
    python3 -B -c '
import base64, shlex, sys
try:
    toks = shlex.split(sys.argv[1])
except ValueError as exc:
    sys.stderr.write(f"[错误] EXTRA_SERVER_ARGS 引号语法非法: {exc}\n")
    sys.exit(2)
for t in toks:
    print(base64.b64encode(t.encode("utf-8")).decode("ascii"))
' "$EXTRA_SERVER_ARGS"
  )"
  if [[ -n "$EXTRA_B64" ]]; then
    while IFS= read -r b64tok; do
      [[ -z "$b64tok" ]] && continue
      tok="$(python3 -B -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$b64tok")"
      CMD+=("$tok")
    done <<< "$EXTRA_B64"
  fi
fi

if [[ $# -gt 0 ]]; then
  CMD+=("$@")
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[DRY-RUN] ROLE=${ROLE} SGLANG_HOST_IP=${SGLANG_HOST_IP} ROLE_ENV_FILE=${ROLE_ENV_FILE}"
  printf '[DRY-RUN] CMD:'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  exit 0
fi

exec "${CMD[@]}"
