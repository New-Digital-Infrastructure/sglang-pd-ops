#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sglang-pd-ops 离线安全防线与工程逻辑单元测试套件（零容器、零网络依赖）。"""
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEPLOY_SH = os.path.join(REPO_ROOT, "scripts", "deploy_node.sh")
ROLLBACK_SH = os.path.join(REPO_ROOT, "scripts", "rollback_release.sh")
CHECK_TREE_SH = os.path.join(REPO_ROOT, "scripts", "check_release_tree.sh")
SELF_CHECK_PY = os.path.join(REPO_ROOT, "build", "bin", "self_check.py")
GW_ENTRY_SH = os.path.join(REPO_ROOT, "build", "bin", "gw_entrypoint.sh")
INF_ENTRY_SH = os.path.join(REPO_ROOT, "build", "bin", "entrypoint.sh")
AUDIT_MAPS_PY = os.path.join(REPO_ROOT, "scripts", "audit_runtime_maps.py")


class TestSafetyGuards(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="sglang_pd_ops_ut_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_file(self, name: str, content: str, executable: bool = False) -> str:
        p = os.path.join(self.tmpdir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        if executable:
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        return p

    def test_role_and_gw_mode_conflict_rejected(self):
        env_p = self._write_file(
            "conflict.env",
            'CONTAINER_NAME="ut-conflict"\nROLE="prefill"\nGW_MODE="1p1d"\n',
        )
        res = subprocess.run(
            ["bash", DEPLOY_SH, "--env", env_p, "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("配置冲突", res.stderr)

    def test_dry_run_stop_is_non_destructive(self):
        env_p = self._write_file("stop.env", 'CONTAINER_NAME="ut-safe-stop"\nROLE="prefill"\n')
        env = os.environ.copy()
        env["CONTAINER_RUNTIME"] = "nonexistent_runtime_binary_should_not_be_called"
        res = subprocess.run(
            ["bash", DEPLOY_SH, "--env", env_p, "--stop", "--dry-run"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("[DRY-RUN-STOP]", res.stdout)
        self.assertIn("ut-safe-stop", res.stdout)

    def test_invalid_gateway_endpoints_rejected(self):
        bad_cases = [
            ("http://192.0.2.11:99999|8999", "http://192.0.2.12:30000"),
            ("ftp://192.0.2.11:30000|8999", "http://192.0.2.12:30000"),
            ("http://user:pass@192.0.2.11:30000|8999", "http://192.0.2.12:30000"),
            ("http://192.0.2.11:30000|0", "http://192.0.2.12:30000"),
            ("http://192.0.2.11:30000|8999", "http://192.0.2.12:30000|8999"),
        ]
        for idx, (p_ep, d_ep) in enumerate(bad_cases):
            env_p = self._write_file(
                f"bad_gw_{idx}.env",
                (
                    f'CONTAINER_NAME="ut-gw-{idx}"\n'
                    'GW_MODE="1p1d"\n'
                    'GW_IMAGE_TAG="demo/gw:v1"\n'
                    f'PREFILL_ENDPOINTS="{p_ep}"\n'
                    f'DECODE_ENDPOINTS="{d_ep}"\n'
                    f'LOG_DIR="{self.tmpdir}/log"\n'
                ),
            )
            res = subprocess.run(
                ["bash", DEPLOY_SH, "--env", env_p, "--dry-run"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2, f"case {idx} should fail with rc=2: {res.stderr}")

    def test_protected_cidr_blocks_standard_hex_octal_int_and_ipv6_mapped(self):
        # 198.51.100.10 == 0xc633640a (hex) == 0306.063.0144.012 (octal)
        # == 3325256714 (decimal int) == ::ffff:198.51.100.10 (IPv4-mapped IPv6)
        env = os.environ.copy()
        env["PROTECTED_CIDRS"] = "198.51.100.0/24"
        variants = [
            "198.51.100.10",
            "0xc633640a",
            "0306.063.0144.012",
            "3325256714",
            "::ffff:198.51.100.10",
        ]
        for idx, host_ip in enumerate(variants):
            env_p = self._write_file(
                f"protected_{idx}.env",
                (
                    f'CONTAINER_NAME="ut-prot-{idx}"\n'
                    'ROLE="prefill"\n'
                    f'SGLANG_HOST_IP="{host_ip}"\n'
                    f'MODEL_HOST_DIR="{self.tmpdir}"\n'
                    'MODEL_PATH="/models/demo"\n'
                    f'CACHE_DIR="{self.tmpdir}/cache"\n'
                    f'LOG_DIR="{self.tmpdir}/log"\n'
                ),
            )
            res = subprocess.run(
                ["bash", DEPLOY_SH, "--env", env_p, "--dry-run"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 99, f"host {host_ip} must be blocked with rc=99: {res.stderr}")
            self.assertIn("安全拦截", res.stderr)

    def test_model_path_traversal_rejected(self):
        os.makedirs(os.path.join(self.tmpdir, "models", "demo"), exist_ok=True)
        env_p = self._write_file(
            "traversal.env",
            (
                'CONTAINER_NAME="ut-trav"\n'
                'ROLE="prefill"\n'
                'IMAGE_TAG="demo/infer:v1"\n'
                'SGLANG_HOST_IP="192.0.2.11"\n'
                f'MODEL_HOST_DIR="{self.tmpdir}/models"\n'
                'MODEL_PATH="/models/../../etc"\n'
                f'CACHE_DIR="{self.tmpdir}/cache"\n'
                f'LOG_DIR="{self.tmpdir}/log"\n'
            ),
        )
        res = subprocess.run(["bash", DEPLOY_SH, "--env", env_p, "--dry-run"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn("/models", res.stderr)

    def test_digest_pinning_supports_docker_local_id_and_blocks_none(self):
        good_sha = "sha256:" + ("a" * 64)
        mock_rt = self._write_file(
            "mock_docker",
            f"""#!/usr/bin/env bash
if [[ "$1" == "image" && "$2" == "inspect" ]]; then
  echo '[{{"Id":"{good_sha}","RepoDigests":[]}}]'
  exit 0
fi
if [[ "$1" == "run" ]]; then
  echo "[MOCK-DRY-RUN] $*"
  exit 0
fi
exit 0
""",
            executable=True,
        )
        model_root = os.path.join(self.tmpdir, "models")
        os.makedirs(os.path.join(model_root, "demo"), exist_ok=True)

        # 1. 清单含 <none> 必须 Fail-Closed 拦截
        bad_manifest = self._write_file("bad_digests.txt", "demo/infer:v1 <none>\n")
        env_p = self._write_file(
            "ok_node.env",
            (
                'CONTAINER_NAME="ut-dig"\n'
                'ROLE="prefill"\n'
                'IMAGE_TAG="demo/infer:v1"\n'
                'SGLANG_HOST_IP="192.0.2.11"\n'
                f'MODEL_HOST_DIR="{model_root}"\n'
                'MODEL_PATH="/models/demo"\n'
                f'CACHE_DIR="{self.tmpdir}/cache"\n'
                f'LOG_DIR="{self.tmpdir}/log"\n'
            ),
        )
        env_bad = os.environ.copy()
        env_bad["CONTAINER_RUNTIME"] = mock_rt
        env_bad["DIGEST_MANIFEST"] = bad_manifest
        res_bad = subprocess.run(["bash", DEPLOY_SH, "--env", env_p, "--dry-run"], capture_output=True, text=True, env=env_bad)
        self.assertEqual(res_bad.returncode, 4, res_bad.stderr)
        self.assertIn("Digest 非法", res_bad.stderr)

        # 2. 本地 docker build Image ID 匹配成功
        good_manifest = self._write_file("good_digests.txt", f"demo/infer:v1 {good_sha}\n")
        env_ok = os.environ.copy()
        env_ok["CONTAINER_RUNTIME"] = mock_rt
        env_ok["DIGEST_MANIFEST"] = good_manifest
        res_ok = subprocess.run(["bash", DEPLOY_SH, "--env", env_p, "--dry-run"], capture_output=True, text=True, env=env_ok)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertIn("[MOCK-DRY-RUN]", res_ok.stdout)

    def test_rollback_blocks_ssh_option_and_protected_remote_host(self):
        env_p = self._write_file("p.env", 'CONTAINER_NAME="ut-p"\nROLE="prefill"\n')
        gw_p = self._write_file("gw.env", 'CONTAINER_NAME="ut-gw"\nGW_MODE="1p1d"\n')

        # 1. `-` 开头主机名防 SSH 选项注入
        res_opt = subprocess.run(
            [
                "bash", ROLLBACK_SH,
                "--env", env_p, "--target-image", "demo/infer:v1",
                "--gw-env", gw_p, "--target-gw-image", "demo/gw:v1",
                "--remote-d-host", "-oProxyCommand=id",
                "--remote-d-env", "/tmp/d.env",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_opt.returncode, 2)
        self.assertIn("安全拦截", res_opt.stderr)

        # 2. 远端主机落入 PROTECTED_CIDRS 必须拦截
        env = os.environ.copy()
        env["PROTECTED_CIDRS"] = "198.51.100.0/24"
        res_prot = subprocess.run(
            [
                "bash", ROLLBACK_SH,
                "--env", env_p, "--target-image", "demo/infer:v1",
                "--gw-env", gw_p, "--target-gw-image", "demo/gw:v1",
                "--remote-d-host", "ops@198.51.100.22",
                "--remote-d-env", "/tmp/d.env",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res_prot.returncode, 99)
        self.assertIn("安全拦截", res_prot.stderr)

    def test_gw_entrypoint_dry_run_1p1d_and_pool_and_bad_url(self):
        env_1p1d = os.environ.copy()
        env_1p1d.update(
            {
                "GW_MODE": "1p1d",
                "PREFILL_ENDPOINTS": "http://192.0.2.11:30000|8999",
                "DECODE_ENDPOINTS": "http://192.0.2.12:30000",
            }
        )
        res = subprocess.run(["bash", GW_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env_1p1d)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--policy round_robin", res.stdout)
        self.assertIn("--port 18074", res.stdout)
        self.assertIn("--disable-retries", res.stdout)

        env_pool = os.environ.copy()
        env_pool.update(
            {
                "GW_MODE": "pool",
                "PREFILL_ENDPOINTS": "http://192.0.2.11:30000|8999,http://192.0.2.13:30000|8999",
                "DECODE_ENDPOINTS": "http://192.0.2.12:30000",
                "MODEL_PATH": "/models/demo-model",
            }
        )
        res_p = subprocess.run(["bash", GW_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env_pool)
        self.assertEqual(res_p.returncode, 0, res_p.stderr)
        self.assertIn("--prefill-policy cache_aware", res_p.stdout)
        self.assertIn("--port 18080", res_p.stdout)

        env_bad = env_1p1d.copy()
        env_bad["DECODE_ENDPOINTS"] = "http://192.0.2.12:99999"
        res_b = subprocess.run(["bash", GW_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env_bad)
        self.assertEqual(res_b.returncode, 2)

    def test_infer_entrypoint_override_precedence_and_extra_args_safety(self):
        # 即使基线文件写死赋值，外置环境变量 TP_SIZE=4、MEM_FRACTION_STATIC=0.90 也必须胜出；
        # 纯空白 EXTRA_SERVER_ARGS 不得在旧版 Bash 下崩溃，带空格引号参数必须保留。
        hard_baseline = self._write_file("hard.env", "TP_SIZE=8\nMEM_FRACTION_STATIC=0.78\n")
        env = os.environ.copy()
        env.update(
            {
                "ROLE": "prefill",
                "SGLANG_HOST_IP": "192.0.2.11",
                "OPS_ROOT": REPO_ROOT,
                "ROLE_ENV_FILE": hard_baseline,
                "TP_SIZE": "4",
                "MEM_FRACTION_STATIC": "0.90",
                "EXTRA_SERVER_ARGS": "   ",
                "SKIP_SELF_CHECK": "1",
            }
        )
        res = subprocess.run(["bash", INF_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--tp-size 4", res.stdout)
        self.assertIn("--mem-fraction-static 0.90", res.stdout)

        env["EXTRA_SERVER_ARGS"] = '--chat-template "a b" --log-level info'
        res2 = subprocess.run(["bash", INF_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env)
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertIn("--chat-template", res2.stdout)
        self.assertIn("a\\ b", res2.stdout)

        # 未闭合引号必须严格报错 rc=2，不得静默吞错
        env["EXTRA_SERVER_ARGS"] = '--chat-template "unclosed'
        res3 = subprocess.run(["bash", INF_ENTRY_SH, "--dry-run"], capture_output=True, text=True, env=env)
        self.assertEqual(res3.returncode, 2)
        self.assertIn("引号语法非法", res3.stderr)

    def test_self_check_fail_closed_placeholder_and_tamper_detection(self):
        sample_file = self._write_file("demo.conf", "KEY=VALUE\n")
        with open(sample_file, "rb") as fh:
            good_sha = hashlib.sha256(fh.read()).hexdigest()

        # 1. SKIP_PLACEHOLDER 默认必须 Fail-Closed 拒绝
        ph_manifest = self._write_file(
            "ph.json",
            json.dumps({"files": {sample_file: "SKIP_PLACEHOLDER"}}),
        )
        res_ph = subprocess.run(["python3", SELF_CHECK_PY, "--manifest", ph_manifest], capture_output=True, text=True)
        self.assertEqual(res_ph.returncode, 1)
        self.assertIn("SKIP_PLACEHOLDER", res_ph.stderr)

        # 2. 真实 SHA256 + required_env 校验通过
        manifest_p = self._write_file(
            "integrity.json",
            json.dumps({"files": {sample_file: good_sha}, "required_env": ["UT_REQ_VAR"]}),
        )
        env_ok = os.environ.copy()
        env_ok["UT_REQ_VAR"] = "present"
        res_ok = subprocess.run(
            ["python3", SELF_CHECK_PY, "--manifest", manifest_p, "--check-env"],
            capture_output=True,
            text=True,
            env=env_ok,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

        # 3. 篡改后必须告警且输出至 stderr
        with open(sample_file, "a", encoding="utf-8") as f:
            f.write("# tampered\n")
        res_bad = subprocess.run(
            ["python3", SELF_CHECK_PY, "--manifest", manifest_p],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("SHA256 不匹配", res_bad.stderr)

    def test_bidirectional_release_tree_audit(self):
        fake_root = os.path.join(self.tmpdir, "rel")
        os.makedirs(os.path.join(fake_root, "scripts"), exist_ok=True)
        os.makedirs(os.path.join(fake_root, "manifests"), exist_ok=True)
        self._write_file("rel/scripts/a.sh", "echo ok\n")

        gen = subprocess.run(["bash", CHECK_TREE_SH, "--generate", "--root", fake_root], capture_output=True, text=True)
        self.assertEqual(gen.returncode, 0, gen.stderr)

        ok = subprocess.run(["bash", CHECK_TREE_SH, "--root", fake_root], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("RELEASE_TREE_BIDIRECTIONAL_OK", ok.stdout)

        # 注入未登记多余文件，反向检测必须捕获
        self._write_file("rel/scripts/stray.tmp", "rogue\n")
        bad = subprocess.run(["bash", CHECK_TREE_SH, "--root", fake_root], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 3)
        self.assertIn("目录污染告警", bad.stderr)

    def test_audit_runtime_maps_parser(self):
        spec = importlib.util.spec_from_file_location("audit_runtime_maps", AUDIT_MAPS_PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sample_lines = [
            "7f00-7f01 r-xp 0000 08:01 123 /usr/lib/libnccl.so.2.21.5\n",
            "7f02-7f03 r-xp 0000 08:01 124 /opt/libs/flash_attn.so (deleted)\n",
            "7f04-7f05 r-xp 0000 08:01 125 /usr/lib/libc.so.6\n",
        ]
        hits = mod.parse_maps_lines(sample_lines, ["libnccl", "flash"])
        self.assertEqual(hits, {"/usr/lib/libnccl.so.2.21.5": False, "/opt/libs/flash_attn.so": True})


if __name__ == "__main__":
    unittest.main()
