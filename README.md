# sglang-pd-ops

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-orange.svg)](LICENSE)

Production-hardened **Prefill-Decode (PD) Disaggregation** deployment, release-freezing, safe rollback, and runtime integrity auditing toolkit for **SGLang**.

Built from real-world multi-node **1P1D** and **multi-node pooled (mPnD)** serving operations, `sglang-pd-ops` packages hardware-agnostic and model-agnostic operational guardrails into a clean, auditable scaffold:

- **Strict Layering of Role Baselines vs. Node Environment**: Container images freeze role-level baselines and integrity assertions, while host IPs, RDMA/NIC topologies, model paths, compilation caches, and credentials remain strictly externalized.
- **Fail-Closed Pre-Flight Guards**: Before stopping or replacing any live container, scripts verify role mutual exclusion, strict URL/port syntax, model directory boundaries (with path-traversal protection), local image digest matching (`RepoDigests` / local build `Id`), and a non-destructive container `--dry-run`.
- **Protected CIDR Circuit Breaker (`PROTECTED_CIDRS`)**: Guards isolated experimental or critical production subnets against accidental targeting—covering standard IPv4/IPv6, hex/octal/decimal integer IPv4 encodings, IPv4-mapped IPv6 (`::ffff:x.x.x.x`), and DNS lookups, with fail-closed local IP enumeration.
- **Bidirectional Release-Tree Integrity Verification**: Validates SHA256 checksums for all tracked files *and* detects any untracked stray files or symlinks polluting the release directory.
- **Non-Invasive `/proc/<pid>/maps` Runtime Auditing**: Inspects loaded shared libraries, SHA256 hashes, and `(deleted)` ghost mappings directly from the Linux host without restarting or instrumenting serving processes.
- **Container Runtime Agnostic**: Supports both `nerdctl` (containerd) and `docker` via `CONTAINER_RUNTIME`.

---

## Repository Layout

```text
sglang-pd-ops/
├── README.md                              # Overview and quick start
├── LICENSE                                # MIT + NO CLAUDE License (MITNC-1.0)
├── .gitignore                             # Excludes local node configs, secrets, caches, and binaries
├── build/
│   ├── Dockerfile.infer.example           # Parameterized, hardware-agnostic inference image recipe
│   ├── Dockerfile.gateway.example         # Standalone SGLang Router PD gateway recipe (1P1D / Pool)
│   └── bin/
│       ├── entrypoint.sh                  # Unified Prefill/Decode entrypoint with --dry-run
│       ├── gw_entrypoint.sh               # 1P1D & Pool router entrypoint with strict endpoint checks
│       └── self_check.py                  # Fail-closed contract-driven SHA256 pre-flight checker
├── configs/
│   ├── prefill.env.example                # Upstream SGLang Prefill role baseline template
│   ├── decode.env.example                 # Upstream SGLang Decode role baseline template
│   ├── node.prefill.env.example           # External Prefill node config template (RFC 5737 IPs)
│   ├── node.decode.env.example            # External Decode node config template (RFC 5737 IPs)
│   ├── node.gateway-1p1d.env.example      # 1P1D gateway config template (default port 18074)
│   ├── node.gateway-pool.env.example      # Pooled gateway config template (default port 18080)
│   └── integrity_manifest.example.json    # External SHA256 integrity contract template
├── manifests/
│   └── IMAGE_DIGESTS.example.txt          # Fail-closed image digest pinning template
├── scripts/
│   ├── deploy_node.sh                     # Production node deployer (pre-flight checks + dry-run)
│   ├── rollback_release.sh                # Single-node & 1P1D coordinated safe rollback script
│   ├── check_release_tree.sh              # Bidirectional SHA256 release-tree auditor
│   ├── health_check.sh                    # Tri-endpoint health check + non-streaming/SSE smoke tests
│   └── audit_runtime_maps.py              # Non-invasive host-side /proc/<pid>/maps library auditor
├── tests/
│   └── test_safety_guards.py              # Zero-container offline safety & logic unit test suite
└── docs/
    ├── ARCHITECTURE.md                    # Layering philosophy, security guards, and 4-tier audit model
    └── OPERATIONS.md                      # Production rollout, rollback, and runtime auditing SOP
```

Further documentation:
- [Architecture Guide](docs/ARCHITECTURE.md)
- [Operations SOP](docs/OPERATIONS.md)

---

## Quick Start

### 1. Run Offline Safety Unit Tests (No Containers or Accelerators Required)

```bash
python3 -B -W error -m unittest discover -s tests -v
```

The test suite verifies:
- Mutual exclusion rejection when both `ROLE` and `GW_MODE` are set;
- Non-destructive `--dry-run --stop` behavior;
- Strict gateway endpoint validation (illegal schemes, embedded credentials, out-of-range ports, invalid Bootstrap ports, and malformed Decode separators);
- `PROTECTED_CIDRS` blocking across standard IPv4, hexadecimal, octal, integer IPv4, and IPv4-mapped IPv6 addresses;
- Image digest pinning for both `docker` local builds and `nerdctl`, plus rejection of `<none>` / malformed manifest entries;
- `entrypoint.sh` override precedence (external `-e` overrides baseline defaults) and safe quoting/empty handling of `EXTRA_SERVER_ARGS`;
- Fail-closed `self_check.py` enforcement (including rejection of `SKIP_PLACEHOLDER` by default);
- `MODEL_PATH` traversal protection, `rollback_release.sh` SSH option/command-injection guards, `audit_runtime_maps.py` parsing, and bidirectional release-tree tamper/pollution detection.

### 2. Prepare Local Node Configurations (Ignored by Git)

```bash
cp configs/node.decode.env.example configs/node.decode.local.env
cp configs/node.prefill.env.example configs/node.prefill.local.env
cp configs/node.gateway-1p1d.env.example configs/node.gateway.local.env
cp manifests/IMAGE_DIGESTS.example.txt manifests/IMAGE_DIGESTS.txt
```

Edit the local copies with your cluster IPs, model paths, and pinned image digests. Both `*.local.env`, `configs/node.*.env`, `configs/prefill.env`, `configs/decode.env`, and `manifests/IMAGE_DIGESTS.txt` are excluded by `.gitignore`.

### 3. Pre-Flight Dry-Run and Deployment

```bash
# Choose container runtime: nerdctl (default) or docker
export CONTAINER_RUNTIME=nerdctl

# Optional: protect isolated clusters or critical subnets (comma-separated CIDRs)
export PROTECTED_CIDRS="198.51.100.0/24"

# Non-destructive pre-flight dry-run
bash scripts/deploy_node.sh --env configs/node.decode.local.env --dry-run
bash scripts/deploy_node.sh --env configs/node.prefill.local.env --dry-run
bash scripts/deploy_node.sh --env configs/node.gateway.local.env --dry-run

# Recommended startup order: Decode -> Prefill -> Gateway
bash scripts/deploy_node.sh --env configs/node.decode.local.env
bash scripts/deploy_node.sh --env configs/node.prefill.local.env
bash scripts/deploy_node.sh --env configs/node.gateway.local.env
```

### 4. Health Verification and Runtime Auditing

```bash
# Health endpoints only (1P1D default gateway port: 18074; Pool default: 18080)
bash scripts/health_check.sh --health-only \
  http://192.0.2.11:30000 http://192.0.2.12:30000 http://192.0.2.11:18074

# End-to-end health + non-streaming & SSE streaming smoke checks
bash scripts/health_check.sh \
  --model sglang-model \
  http://192.0.2.11:30000 http://192.0.2.12:30000 http://192.0.2.11:18074

# Non-invasive Linux host audit of loaded shared libraries inside a running container
python3 scripts/audit_runtime_maps.py sglang-pd-prefill-01 \
  --runtime nerdctl \
  --lib-keywords "libnccl,flash,sgl_kernel"
```

---

## Security & Compliance Notice

- This repository contains **zero** proprietary binaries, vendor SDKs, model weights, internal network topologies, benchmark logs, or credentials.
- All example IP addresses strictly use [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737) documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- In production, maintain your own private `manifests/IMAGE_DIGESTS.txt` and local node configuration files outside version control.

---

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** — SPDX `LicenseRef-MITNC-1.0`. See [LICENSE](LICENSE) for full terms and conditions.
