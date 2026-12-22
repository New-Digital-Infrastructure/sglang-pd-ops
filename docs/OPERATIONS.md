# 标准运维手册（Operations SOP）

## 一、发布封存与双向校验

在完成配置定稿并准备分发至多台生产节点前，先生成静态受控清单：

```bash
bash scripts/check_release_tree.sh --generate
```

将发布目录同步至各节点后，在每台节点上执行双向完整性审计：

```bash
bash scripts/check_release_tree.sh
```

若返回 `RELEASE_TREE_BIDIRECTIONAL_OK tracked=<N> untracked=0`，表明所有受控文件逐字节一致且无任何多余临时文件或符号链接混入。

---

## 二、标准上线流程

### 1. 锁定镜像摘要（Digest）

将已验收镜像的真实摘要登记到 `manifests/IMAGE_DIGESTS.txt`：

```bash
# 推送/拉取自 Registry 的镜像（RepoDigest，兼容 docker / nerdctl）
docker image inspect --format '{{index .RepoDigests 0}}' your-registry/sglang-pd-infer:v1.0.0

# 本地 docker build 未推送镜像（使用 Image ID）
docker image inspect --format '{{.Id}}' your-registry/sglang-pd-infer:v1.0.0

# 本地 nerdctl build 镜像（Target Digest）
nerdctl images --digests --format '{{.Repository}}:{{.Tag}} {{.Digest}}'
```

### 2. 无副作用预演（Dry-Run）

```bash
export PROTECTED_CIDRS="198.51.100.0/24"
bash scripts/deploy_node.sh --env configs/node.decode.local.env --dry-run
bash scripts/deploy_node.sh --env configs/node.prefill.local.env --dry-run
bash scripts/deploy_node.sh --env configs/node.gateway.local.env --dry-run
```

### 3. 正式拉起与健康验收

按 **Decode -> Prefill -> Gateway** 顺序依次拉起，随后执行端到端冒烟（1P1D 默认网关端口 `18074`，Pool 模式默认 `18080`）：

```bash
bash scripts/health_check.sh \
  --model sglang-model \
  http://192.0.2.11:30000 http://192.0.2.12:30000 http://192.0.2.11:18074
```

> **安全边界提示**：`scripts/deploy_node.sh` 通过 Bash `source` 加载外置节点 `.env` 文件，仅应由具备宿主机管理员权限的运维人员维护，且默认已由 `.gitignore` 阻止入库。

---

## 三、安全回滚流程

### 单机回滚预演与执行

```bash
# 先预演（校验旧版本镜像 Digest 与容器内参数解析，不停止现网容器）
bash scripts/rollback_release.sh \
  --env configs/node.prefill.local.env \
  --target-image your-registry/sglang-pd-infer:v1.0.0 \
  --dry-run

# 确认无误后正式切换并等待健康探针恢复
bash scripts/rollback_release.sh \
  --env configs/node.prefill.local.env \
  --target-image your-registry/sglang-pd-infer:v1.0.0 \
  --health-url http://192.0.2.11:30000 \
  --wait-timeout-secs 1800
```

> **冷启动超时提示**：若目标版本无对应编译缓存（冷编译场景），请根据模型规模显式调大 `--wait-timeout-secs`（例如 `5400` 或 `7200`）。

### 1P1D 整组协同回滚

```bash
export PROTECTED_CIDRS="198.51.100.0/24"
bash scripts/rollback_release.sh \
  --env configs/node.prefill.local.env \
  --target-image your-registry/sglang-pd-infer:v1.0.0 \
  --gw-env configs/node.gateway.local.env \
  --target-gw-image your-registry/sglang-pd-gw:v1.0.0 \
  --remote-d-host ops@192.0.2.12 \
  --remote-rel-dir /opt/sglang-pd-ops \
  --remote-d-env /opt/sglang-pd-ops/configs/node.decode.local.env \
  --dry-run
```

> **非原子切换预案**：整组回滚按 **Decode -> Prefill -> Gateway** 顺序执行；所有节点在阶段 1 均完成无副作用预检。若阶段 2 中途因网络中断，只需重新执行同一命令即可幂等收敛至目标版本。

---

## 四、运行态非侵入审计

在 Linux 宿主机上，定期或变更后核验容器内实际内存加载的共享库：

```bash
python3 scripts/audit_runtime_maps.py sglang-pd-prefill-01 \
  --runtime nerdctl \
  --lib-keywords "libnccl,flash,sgl_kernel,deep_gemm"
```

重点关注返回 JSON 中的三项指标：
- `matched_process_count` 是否与预期并行度（TP/DP/CP）一致；
- `deleted_libraries` 必须为空数组 `[]`；
- `audit_passed` 必须为 `true`。
