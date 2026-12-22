#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# 独立 SGLang Router PD 分离网关容器入口
# - 支持 1p1d（round_robin）与 pool（cache_aware + round_robin）两种生产模式
# - 容器内同样执行严格 URL、协议、主机、端口（1..65535）及 Bootstrap 端口校验
# - 支持 --dry-run 无副作用预演
# ==============================================================================

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  shift
fi

GW_MODE="${GW_MODE:-1p1d}"
if [[ "$GW_MODE" != "1p1d" && "$GW_MODE" != "pool" ]]; then
  echo "[错误] GW_MODE 仅支持 1p1d 或 pool（当前: '${GW_MODE}'）" >&2
  exit 2
fi

: "${PREFILL_ENDPOINTS:?[错误] 必须设置 PREFILL_ENDPOINTS（逗号分隔，格式 http://host:port|bootstrap_port）}"
: "${DECODE_ENDPOINTS:?[错误] 必须设置 DECODE_ENDPOINTS（逗号分隔，格式 http://host:port）}"

if [[ -z "${GW_PORT:-}" ]]; then
  if [[ "$GW_MODE" == "pool" ]]; then
    GW_PORT="18080"
  else
    GW_PORT="18074"
  fi
fi

if [[ ! "$GW_PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$GW_PORT < 1 || 10#$GW_PORT > 65535 )); then
  echo "[错误] 非法 GW_PORT='${GW_PORT}'（需为 1-65535 整数）" >&2
  exit 2
fi

GW_LOG_DIR="${GW_LOG_DIR:-/var/log/sglang-pd-gw}"
CMD=(python3 -m sglang_router.launch_router --pd-disaggregation)

if [[ "$GW_MODE" == "pool" ]]; then
  MODEL_PATH="${MODEL_PATH:-/models/your-model}"
  if [[ "$DRY_RUN" != "1" && ! -d "$MODEL_PATH" ]]; then
    echo "[错误] Pool 模式需要挂载只读模型分词器目录，容器内路径不存在: ${MODEL_PATH}" >&2
    exit 3
  fi
  GW_PROM_PORT_EFF="${GW_PROM_PORT:-29080}"
  if [[ ! "$GW_PROM_PORT_EFF" =~ ^[0-9]{1,5}$ ]] || (( 10#$GW_PROM_PORT_EFF < 1 || 10#$GW_PROM_PORT_EFF > 65535 )); then
    echo "[错误] 非法 GW_PROM_PORT='${GW_PROM_PORT_EFF}'（需为 1-65535 整数）" >&2
    exit 2
  fi
  CMD+=(
    --host 0.0.0.0
    --port "$GW_PORT"
    --prefill-policy "${PREFILL_POLICY:-cache_aware}"
    --decode-policy "${DECODE_POLICY:-round_robin}"
    --balance-abs-threshold "${BALANCE_ABS_THRESHOLD:-1}"
    --balance-rel-threshold "${BALANCE_REL_THRESHOLD:-1.01}"
    --max-concurrent-requests "${MAX_CONCURRENT_REQUESTS:-8192}"
    --model-path "$MODEL_PATH"
    --prometheus-port "$GW_PROM_PORT_EFF"
    --disable-retries
    --log-dir "$GW_LOG_DIR"
  )
else
  CMD+=(
    --host 0.0.0.0
    --port "$GW_PORT"
    --policy "${ROUTER_POLICY:-round_robin}"
    --max-concurrent-requests "${MAX_CONCURRENT_REQUESTS:-4096}"
    --disable-retries
    --log-dir "$GW_LOG_DIR"
  )
fi

# 使用 Python urlsplit 严格校验并通过命令替换返回结果（确保非零退出码 100% 严格传播）
PARSED_B64="$(
  python3 -B - "$PREFILL_ENDPOINTS" "$DECODE_ENDPOINTS" <<'PYEP'
import base64, re, sys
from urllib.parse import urlsplit

p_raw, d_raw = sys.argv[1], sys.argv[2]

def validate_url(url: str, raw_item: str, kind: str):
    if not url or any(ch.isspace() for ch in url):
        sys.stderr.write(f"[错误] 非法的 {kind} 端点 URL: '{raw_item}'\n")
        sys.exit(2)
    try:
        u = urlsplit(url)
    except Exception as exc:
        sys.stderr.write(f"[错误] 无法解析 {kind} 端点 URL '{raw_item}': {exc}\n")
        sys.exit(2)
    if u.scheme not in ("http", "https"):
        sys.stderr.write(f"[错误] {kind} 端点必须使用 http/https 协议: '{raw_item}'\n")
        sys.exit(2)
    if u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ("", "/"):
        sys.stderr.write(f"[错误] {kind} 端点不允许携带凭据、路径或查询参数: '{raw_item}'\n")
        sys.exit(2)
    host = u.hostname
    if not host or not re.fullmatch(r"[A-Za-z0-9._:-]+", host):
        sys.stderr.write(f"[错误] {kind} 端点主机非法: '{raw_item}'\n")
        sys.exit(2)
    try:
        port = u.port
    except ValueError:
        sys.stderr.write(f"[错误] {kind} 端点端口超出合法范围 (1-65535): '{raw_item}'\n")
        sys.exit(2)
    if port is None or not (1 <= port <= 65535):
        sys.stderr.write(f"[错误] {kind} 端点必须显式指定合法端口 (1-65535): '{raw_item}'\n")
        sys.exit(2)

out = []
p_cnt = 0
for seg in p_raw.split(","):
    item = seg.strip()
    if not item:
        continue
    if "|" in item:
        if item.count("|") != 1:
            sys.stderr.write(f"[错误] Prefill 端点包含多个 '|' 分隔符: '{item}'\n")
            sys.exit(2)
        url, bs = [x.strip() for x in item.split("|", 1)]
        bs = bs or "8999"
    else:
        url, bs = item, "8999"
    validate_url(url, item, "Prefill")
    if not re.fullmatch(r"[0-9]{1,5}", bs) or not (1 <= int(bs) <= 65535):
        sys.stderr.write(f"[错误] 非法 Prefill Bootstrap 端口 (需 1-65535): '{bs}'\n")
        sys.exit(2)
    out.extend(["--prefill", url, bs])
    p_cnt += 1

d_cnt = 0
for seg in d_raw.split(","):
    item = seg.strip()
    if not item:
        continue
    if "|" in item:
        sys.stderr.write(f"[错误] Decode 端点不应包含 '|': '{item}'\n")
        sys.exit(2)
    validate_url(item, item, "Decode")
    out.extend(["--decode", item])
    d_cnt += 1

if p_cnt <= 0 or d_cnt <= 0:
    sys.stderr.write(f"[错误] 至少需要 1 个有效 Prefill 端点与 1 个有效 Decode 端点（P={p_cnt}, D={d_cnt}）\n")
    sys.exit(2)

for tok in [f"P_COUNT={p_cnt}", f"D_COUNT={d_cnt}"] + out:
    print(base64.b64encode(tok.encode("utf-8")).decode("ascii"))
PYEP
)"

PARSED_ARGS=()
while IFS= read -r b64tok; do
  [[ -z "$b64tok" ]] && continue
  tok="$(python3 -B -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.argv[1]).decode("utf-8"))' "$b64tok")"
  PARSED_ARGS+=("$tok")
done <<< "$PARSED_B64"

P_COUNT="${PARSED_ARGS[0]#P_COUNT=}"
D_COUNT="${PARSED_ARGS[1]#D_COUNT=}"
if [[ "${#PARSED_ARGS[@]}" -gt 2 ]]; then
  CMD+=("${PARSED_ARGS[@]:2}")
fi

if [[ "$DRY_RUN" == "1" ]]; then
  echo "[DRY-RUN] GW_MODE=${GW_MODE} GW_PORT=${GW_PORT} P_COUNT=${P_COUNT} D_COUNT=${D_COUNT}"
  printf '[DRY-RUN] CMD:'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  exit 0
fi

mkdir -p "$GW_LOG_DIR"
exec "${CMD[@]}"
