# 架构设计原则（Architecture）

大规模 LLM 推理从实验室调优迈向生产批量交付时，最容易踩坑的往往不是单个算子，而是**配置漂移、环境耦合、误删现网容器和无法安全回滚**。`sglang-pd-ops` 的核心工程设计围绕以下五条原则展开：

## 1. 角色基线固化与节点环境严格分层

| 层级 | 管理对象 | 存放位置 | 变更频率 |
|---|---|---|---|
| **镜像固化层** | 推理底座、角色基线配置（`prefill.env` / `decode.env`）、入口脚本、完整性断言 | 不可变容器镜像（Digest 锁定） | 随版本迭代（`v1.0.0 -> v1.0.1`） |
| **外置节点层** | 主机 IP、RDMA 网卡映射、模型权重目录、编译缓存路径、日志目录、凭据 | 宿主机本地 `node.*.local.env`（禁止入库） | 随具体机房与节点部署变化 |

> **编译缓存隔离建议**：不同驱动、SDK、内核模块或推理框架版本切忌复用同一编译缓存目录，建议在宿主机路径中显式带上版本指纹（例如 `cache_v1.0.0_drvX_sdkY`）。

## 2. Fail-Closed（失败即拦截）前置防线

传统运维脚本常见隐患是先 `rm -f` 删掉旧容器，随后才发现新镜像不存在、参数非法或挂载目录缺失，导致现网服务无故中断。

`scripts/deploy_node.sh` 与 `scripts/rollback_release.sh` 将所有高风险校验全部前置在销毁旧容器之前：
1. 受保护网段熔断校验（本机 IP + 配置目标 IP/端点）；
2. 角色冲突校验（`ROLE` 与 `GW_MODE` 严格互斥）；
3. 端口、协议、URL、Bootstrap 端口语法校验；
4. 宿主机模型目录存在性校验；
5. 本地镜像存在性与 `manifests/IMAGE_DIGESTS.txt` 精确 Digest 比对；
6. 启动临时一次性容器执行 `--dry-run` 校验入口参数解析，通过后才替换旧容器。

## 3. 受保护网段防误触熔断（Protected CIDR Guard）

在多组并发实验与生产集群混布的机房环境中，运维脚本配置填错一个数字就可能把命令发到隔离实验机或核心生产节点。

通过 `PROTECTED_CIDRS`（逗号分隔 CIDR 列表），部署脚本会同时校验：
- 宿主机当前所有 IP；
- `SGLANG_HOST_IP`；
- 网关 `PREFILL_ENDPOINTS` 与 `DECODE_ENDPOINTS` 的每一个目标主机。

为了防范非常规写法绕过正则，脚本使用标准库 `ipaddress`、`socket.inet_aton` 与 `socket.getaddrinfo` 对十进制/十六进制/八进制 IPv4、IPv4-mapped IPv6（`::ffff:x.x.x.x`）及域名解析结果做深度归约判定。

## 4. 网关模式解耦（1P1D vs Pool）

- **1P1D 模式（`GW_MODE=1p1d`）**：采用 `round_robin`、禁用隐式重试（`--disable-retries`），无需在网关侧加载分词器，适合确定性性能验收与标准单组生产单元。
- **多机池化模式（`GW_MODE=pool`）**：Prefill 侧采用 `cache_aware` 提升前缀缓存命中率，Decode 侧采用 `round_robin` 均衡解码压力，并强制挂载只读模型目录以支持路由分词。

## 5. 四层证据链审计模型

在生产变更验收中，应严格区分以下四个不同层级的证据，切忌互相替代：
1. **静态发布树完整性**：`scripts/check_release_tree.sh`（正向防篡改 + 反向防目录污染）；
2. **启动前容器内文件断言**：`build/bin/self_check.py`（契约驱动 SHA256 锁定）；
3. **运行态动态库实载审计**：`scripts/audit_runtime_maps.py`（直接核查 `/proc/<pid>/maps`，捕获热替换残留 `(deleted)` 映射）；
4. **端到端业务与流式冒烟**：`scripts/health_check.sh`（三端 `/health` + 非流式 + SSE `data: [DONE]` 校验）。
