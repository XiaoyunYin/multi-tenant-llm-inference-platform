"""Offline checks for the shared kind deploy rehearsal."""

import json
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import kind_deploy


class KindDeployTests(unittest.TestCase):
    def test_create_binds_containerd_registry_path_and_server(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            case = kind_deploy.Rehearsal(work, work, "candidate", "baseline")
            config = b"""[plugins."io.containerd.cri.v1.images".registry]
    config_path = "/etc/containerd/certs.d"
"""
            mirror = kind_deploy.registry_hosts(case.registry).encode()

            def command(*argv, **kwargs):
                if argv[1:3] == ("create", "cluster"):
                    path = argv[argv.index("--config") + 1]
                    loaded = json.loads(Path(path).read_bytes())
                    self.assertEqual(loaded["nodes"][0]["labels"], {"m5-role": "cpu"})
                    self.assertEqual(loaded["containerdConfigPatches"], [
                        '[plugins."io.containerd.grpc.v1.cri".registry]\n'
                        '  config_path = "/etc/containerd/certs.d"\n'
                    ])
                if argv[1] == "port":
                    return b"127.0.0.1:5017\n"
                if argv[-4:] == ("get", "node", case.node, "-o"):
                    self.fail("node readback must request JSON")
                if argv[-5:] == ("get", "node", case.node, "-o", "json"):
                    return b'{"spec":{"taints":null}}'
                if "tee" in argv:
                    self.assertEqual(kwargs["input"], mirror)
                if argv[-3:] == ("containerd", "config", "dump"):
                    return config
                if "cat" in argv:
                    return mirror
                return b""

            with patch("kind_deploy.call", side_effect=command) as invoked:
                case.create()
            self.assertTrue(any(call.args[1:3] == ("create", "cluster") for call in invoked.call_args_list))
            self.assertEqual(case.registry_hosts_path, "/etc/containerd/certs.d/localhost:5017/hosts.toml")
            self.assertIn(f'server = "http://{case.registry}:5000"\n'.encode(), mirror)
            self.assertIn(f'[host."http://{case.registry}:5000"]\n'.encode(), mirror)
            self.assertIn(b'capabilities = ["pull", "resolve"]', mirror)

    def test_readiness_failure_captures_all_nonready_pods_and_node_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            case = kind_deploy.Rehearsal(work, work, "candidate", "baseline")
            case.owned_cluster = True
            case.registry_hosts_path = "/etc/containerd/certs.d/localhost:5017/hosts.toml"
            reference = "localhost:5017/mock@sha256:" + "a" * 64
            case.pull_references = (reference,)
            salt = "salt-fixture-to-redact"
            (work / "cache-salt.secret").write_text(salt)
            pods = [
                {
                    "metadata": {"name": name},
                    "status": {"conditions": [{"type": "Ready", "status": status}]},
                    "spec": {"containers": [{"image": reference}]},
                }
                for name, status in (("gateway-0", "False"), ("vllm-0", "False"), ("redis-0", "True"))
            ]
            calls = []

            def command(argv, **_):
                calls.append(argv)
                code, stdout, stderr = 0, b"", b""
                if argv[-4:] == ["get", "pods", "-o", "json"]:
                    stdout = json.dumps({"items": pods}).encode()
                elif "describe" in argv:
                    stdout = f"Authorization: Bearer {case.credential}\n".encode()
                elif "events" in argv:
                    stdout = f"FailedMount {salt}\n".encode()
                elif argv[-3:] == ["crictl", "pull", reference]:
                    code = 1
                    stderr = (f"first error: 172.18.0.12\n{case.credential}\n" + "x" * 5000 + "\nlast error\n").encode()
                elif argv[-3:] == ["containerd", "config", "dump"]:
                    stdout = (
                        b'[plugins."io.containerd.cri.v1.images".registry]\n'
                        b'  config_path = "/etc/containerd/certs.d"\n'
                        b'[plugins.unrelated]\n  secret = "unrelated-config"\n'
                    )
                elif argv[-3:] == ["getent", "hosts", case.registry]:
                    stdout = f"172.18.0.12 {case.registry}\n".encode()
                elif argv[-2:] == ["cat", case.registry_hosts_path]:
                    stdout = kind_deploy.registry_hosts(case.registry).encode()
                elif "journalctl" in argv:
                    stdout = b"journal fixture"
                return subprocess.CompletedProcess(argv, code, stdout, stderr)

            with patch("kind_deploy.subprocess.run", side_effect=command):
                with self.assertRaisesRegex(TimeoutError, "original readiness failure"):
                    with case.stage("helm-install-baseline"):
                        raise TimeoutError("original readiness failure")
            raw = (work / "diagnostics-helm-install-baseline.json").read_text(encoding="utf-8")
            evidence = json.loads(raw)
            self.assertEqual([row["pod"] for row in evidence["non_ready_pods"]], ["gateway-0", "vllm-0"])
            self.assertTrue(all(row["events"]["status"] == "pass" for row in evidence["non_ready_pods"]))
            self.assertIn("config_path", evidence["containerd_registry"]["stdout"]["text"])
            self.assertIn("[ip-1]", evidence["registry_dns"]["stdout"]["text"])
            self.assertIn("server =", evidence["hosts_toml"]["stdout"]["text"])
            self.assertEqual(evidence["containerd_journal"]["stdout"]["text"], "journal fixture")
            self.assertTrue(any(row[-5:] == ["journalctl", "-u", "containerd", "--lines=200", "--no-pager"] for row in calls))
            pull, = evidence["pulls"]
            self.assertEqual(pull["reference"], reference)
            self.assertFalse(pull["stderr"]["truncated"])
            self.assertTrue(pull["stderr"]["text"].startswith("first error: [ip-1]"))
            self.assertTrue(pull["stderr"]["text"].endswith("last error\n"))
            for private in (case.credential, salt, "172.18.0.12", "unrelated-config"):
                self.assertNotIn(private, raw)

    def test_prepull_fails_fast_with_first_node_error(self):
        case = kind_deploy.Rehearsal(Path("."), Path("."), "candidate", "baseline")
        case.pull_references = ("local/first", "local/second", "local/third")
        row = {}
        replies = [
            subprocess.CompletedProcess([], 0, b"first image pulled", b""),
            subprocess.CompletedProcess([], 1, b"", b"node registry error"),
        ]
        with patch("kind_deploy.subprocess.run", side_effect=replies) as pull:
            with self.assertRaisesRegex(RuntimeError, "node registry error"):
                case.pull_images(row)
        self.assertEqual(pull.call_count, 2)
        self.assertEqual([item["reference"] for item in row["pulls"]], ["local/first", "local/second"])
        self.assertEqual(row["pulls"][1]["stderr"]["text"], "node registry error")

    def test_diagnostic_cap_marks_truncated_output(self):
        result = kind_deploy.DiagnosticCapture().output(b"x" * (kind_deploy.DIAGNOSTIC_OUTPUT_BYTES + 1))
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["text"].encode()), kind_deploy.DIAGNOSTIC_OUTPUT_BYTES)

    def test_generated_salt_passes_gateway_config_check(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            kind_deploy.write_gateway_config(work, "generated-config-fixture")
            salt = work / "cache-salt.secret"
            env = {
                **{
                    key: value
                    for key, value in os.environ.items()
                    if not key.startswith(
                        (
                            "ADMISSION_",
                            "BACKEND",
                            "GATEWAY_",
                            "OTEL_",
                            "REDIS_",
                            "TENANT_",
                            "CACHE_SALT_",
                        )
                    )
                },
                "TENANT_CONFIG_PATH": str(work / "tenants.json"),
                "CACHE_SALT_SECRET_FILE": str(salt),
                "OTEL_TRACES_EXPORTER": "none",
            }
            command = ["go", "run", "./cmd/gateway", "--check-config"]

            def check():
                return subprocess.run(
                    command,
                    cwd=kind_deploy.ROOT,
                    env=env,
                    capture_output=True,
                    timeout=120,
                )

            result = check()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            salt.write_bytes(salt.read_bytes() + b"=")
            padded = check()
            self.assertNotEqual(padded.returncode, 0)
            self.assertIn(
                b"canonical unpadded base64url-encoded 32-byte",
                padded.stdout + padded.stderr,
            )

    def test_registry_manifest_and_config_identities_are_distinct(self):
        config = "sha256:" + "f" * 64
        manifest = json.dumps({"config": {"digest": config}}).encode()
        platform = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = json.dumps(
            {
                "manifests": [
                    {
                        "digest": platform,
                        "platform": {"os": "linux", "architecture": "amd64"},
                    },
                ]
            }
        ).encode()
        top = "sha256:" + hashlib.sha256(index).hexdigest()
        connection = MagicMock()
        for blob, digest in ((index, top), (manifest, platform)):
            mock_response = MagicMock(status=200)
            mock_response.read.return_value = blob
            mock_response.getheader.return_value = digest
            if digest == top:
                first = mock_response
            else:
                second = mock_response
        connection.getresponse.return_value.__enter__.side_effect = [first, second]
        with patch("kind_deploy.http.client.HTTPConnection", return_value=connection):
            self.assertEqual(
                kind_deploy.registry_image(5000, "test", "tag"), (top, platform, config)
            )
            first.getheader.return_value = config
            connection.getresponse.return_value.__enter__.side_effect = [first]
            with self.assertRaisesRegex(
                ValueError, "registry manifest digest mismatch"
            ):
                kind_deploy.registry_image(5000, "test", "tag")

    def test_running_image_requires_both_expected_spec_and_runtime_digest(self):
        manifest = "sha256:" + "a" * 64
        config = "sha256:" + "b" * 64
        ref = "localhost:5000/image@" + manifest
        image = {"reference": ref, "config_digest": config}
        pod = {
            "spec": {"containers": [{"name": "gateway", "image": ref}]},
            "status": {
                "containerStatuses": [
                    {
                        "name": "gateway",
                        "ready": True,
                        "imageID": ref,
                        "state": {"running": {}},
                    }
                ]
            },
        }
        status = pod["status"]["containerStatuses"][0]
        self.assertEqual(kind_deploy.runtime_image(pod, image), manifest)
        status["imageID"] = "containerd://" + config
        self.assertEqual(kind_deploy.runtime_image(pod, image), config)
        status["imageID"] = "sha256:" + "c" * 64
        self.assertIsNone(kind_deploy.runtime_image(pod, image))
        status["imageID"] = ref
        status["state"] = {"waiting": {}}
        self.assertIsNone(kind_deploy.runtime_image(pod, image))

    def test_trace_must_match_the_smoke_response_and_completed_server_span(self):
        trace_id = "a" * 32
        log = (
            "Span #0\n"
            f"    Trace ID       : {trace_id}\n"
            "    ID             : 0123456789abcdef\n"
            "    Name           : chat.completions\n"
            "    Kind           : Server\n"
            "    Start time     : 2026-11-28 00:00:00 +0000 UTC\n"
            "    End time       : 2026-11-28 00:00:01 +0000 UTC\n"
            "     -> inference.terminal.cause: Str(completed)\n"
        )
        self.assertEqual(
            kind_deploy.matching_trace(log, trace_id)["terminal_outcome"], "completed"
        )
        self.assertIsNone(kind_deploy.matching_trace(log, "b" * 32))
        self.assertIsNone(
            kind_deploy.matching_trace(
                log.replace("Str(completed)", "Str(client_cancelled)"), trace_id
            )
        )

    def test_cpu_render_gate_refuses_gpu_requests(self):
        pod = {
            "nodeSelector": {"m5-role": "cpu"},
            "containers": [{"image": "mock.invalid/fixture", "resources": {"limits": {"cpu": "1"}}}],
        }
        manifest = {"kind": "Deployment", "spec": {"template": {"spec": pod}}}
        kind_deploy.verify_cpu_chart(json.dumps(manifest))
        pod["containers"][0]["resources"]["limits"]["nvidia.com/gpu"] = "1"
        with self.assertRaisesRegex(ValueError, "must not request a GPU"):
            kind_deploy.verify_cpu_chart(json.dumps(manifest))

    def test_values_bind_mock_without_mutating_the_chart_defaults(self):
        image = {"reference": "mock.invalid/image@sha256:" + "a" * 64}
        values = json.loads(
            kind_deploy.Rehearsal(Path("."), Path("."), "a", "b").values(image, image)
        )
        self.assertEqual(values["gatewayImage"], image["reference"])
        self.assertEqual(values["clientImage"], image["reference"])
        self.assertEqual(values["engine"]["nodeRole"], "cpu")
        self.assertEqual(values["engine"]["mockConfigMap"], "mock-engine")
        self.assertIsNone(values["engine"]["resources"]["requests"]["nvidia.com/gpu"])
        self.assertFalse(values["devicePlugin"]["enabled"])
