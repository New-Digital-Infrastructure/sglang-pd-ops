#!/usr/bin/env bash
set -Eeuo pipefail

# ==============================================================================
# SGLang PD 三端健康检查与非流式 / SSE 流式冒烟验证脚本
# 提示：部分推理服务 /health 默认会触发 1-Token 生成；如只需探活而不做完整冒烟，
#       可传入 --health-only。
# ==============================================================================

MODEL_NAME="sglang-model"
HEALTH_ONLY=0
POSITIONAL=()

usage() {
  echo "用法: $0 [--model <served_model_name>] [--health-only] <P_URL> <D_URL> <GW_URL>" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --model)
      [[ $# -ge 2 ]] || { echo "[错误] --model 缺少参数" >&2; usage; exit 2; }
      MODEL_NAME="$2"; shift 2 ;;
    --health-only) HEALTH_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*)
      echo "[错误] 未知参数: ${1}" >&2
      usage
      exit 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done

if [[ "${#POSITIONAL[@]}" -ne 3 ]]; then
  usage
  exit 2
fi

P_URL="${POSITIONAL[0]%/}"
D_URL="${POSITIONAL[1]%/}"
GW_URL="${POSITIONAL[2]%/}"

http_code() {
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" || true)"
  [[ -n "$code" ]] || code="000"
  printf '%s' "$code"
}

P_CODE="$(http_code "${P_URL}/health")"
D_CODE="$(http_code "${D_URL}/health")"
G_CODE="$(http_code "${GW_URL}/health")"
echo "[健康探针] P(${P_URL})=${P_CODE} | D(${D_URL})=${D_CODE} | GW(${GW_URL})=${G_CODE}"
[[ "$P_CODE" == "200" && "$D_CODE" == "200" && "$G_CODE" == "200" ]] || exit 1

if [[ "$HEALTH_ONLY" == "1" ]]; then
  echo "[仅探活模式通过] 三端均返回 HTTP 200。"
  exit 0
fi

# 1. 非流式推理冒烟校验（-f 校验 HTTP 2xx，Python 严格解析 JSON 防 SIGPIPE）
PAYLOAD_NONSTREAM="$(python3 -B -c 'import json,sys; print(json.dumps({"model": sys.argv[1], "prompt": "1+1=", "max_tokens": 8, "temperature": 0}))' "$MODEL_NAME")"
SMOKE="$(curl -fsS --max-time 30 "${GW_URL}/v1/completions" -H 'Content-Type: application/json' -d "$PAYLOAD_NONSTREAM")"
python3 -B - "$SMOKE" <<'PYCHK'
import json, sys
try:
    obj = json.loads(sys.argv[1])
except Exception as exc:
    sys.stderr.write(f"[非流式冒烟失败] 响应非合法 JSON: {exc}\n")
    sys.exit(2)
choices = obj.get("choices")
if not isinstance(choices, list) or not choices:
    sys.stderr.write(f"[非流式冒烟失败] 响应缺少非空 choices 字段: {sys.argv[1][:300]}\n")
    sys.exit(2)
PYCHK
echo "[非流式冒烟通过]"

# 2. 真实 SSE 流式推理冒烟校验（兼容 CRLF，无 pipe SIGPIPE 风险）
PAYLOAD_STREAM="$(python3 -B -c 'import json,sys; print(json.dumps({"model": sys.argv[1], "prompt": "2+2=", "max_tokens": 8, "temperature": 0, "stream": True}))' "$MODEL_NAME")"
SSE_OUT="$(curl -fsS -N --max-time 30 "${GW_URL}/v1/completions" -H 'Content-Type: application/json' -d "$PAYLOAD_STREAM")"
SSE_CHUNKS="$(python3 -B - "$SSE_OUT" <<'PYSSE'
import sys
lines = [ln.rstrip("\r") for ln in sys.argv[1].splitlines()]
data_lines = [ln for ln in lines if ln.startswith("data:")]
has_done = any(ln.strip() == "data: [DONE]" for ln in data_lines)
if not data_lines or not has_done:
    sys.stderr.write("[流式冒烟失败] 缺少 SSE data 块或 data: [DONE] 终止符\n")
    sys.exit(3)
print(len(data_lines))
PYSSE
)"
echo "[流式冒烟通过] SSE data 块数=${SSE_CHUNKS}（含 data: [DONE]）"
