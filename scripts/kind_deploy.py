"""Run the CPU Helm install, upgrade, authenticated smoke, and rollback on kind."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.request

import yaml

from inference_platform.credential_redaction import redact_values


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/inference-platform"
OBSERVABILITY = ROOT / "deploy/observability"
PINS = json.loads((ROOT / "deploy/package-a/pins.json").read_bytes())
HELM = json.loads((CHART.parent / "tool-pins.json").read_bytes())["helm"]["linux-amd64"]
REGISTRY = "registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TRACE = re.compile(r"[0-9a-f]{32}")
RELEASE = "streaming"
METRICS = (
    "inference_gateway_first_content_seconds",
    "inference_gateway_request_duration_seconds",
    "inference_gateway_request_slo_met_total",
)
MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    )
)
REGISTRY_CONFIG_DIR = "/etc/containerd/certs.d"
DIAGNOSTIC_OUTPUT_BYTES = 32 * 1024
DIAGNOSTIC_SECONDS = 150


def kind_config():
    return {
        "kind": "Cluster",
        "apiVersion": "kind.x-k8s.io/v1alpha4",
        "containerdConfigPatches": [
            '[plugins."io.containerd.grpc.v1.cri".registry]\n'
            f'  config_path = "{REGISTRY_CONFIG_DIR}"\n'
        ],
        "nodes": [{"role": "control-plane", "labels": {"m5-role": "cpu"}}],
    }


def registry_hosts(registry):
    address = f"http://{registry}:5000"
    return (
        f'server = "{address}"\n'
        f'[host."{address}"]\n'
        '  capabilities = ["pull", "resolve"]\n'
    )


def registry_config(stdout):
    """Retain the registry tables and their effective config_path."""
    lines = []
    in_registry = False
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        if line.lstrip().startswith("["):
            in_registry = bool(re.search(r"\.registry(?:[.\]])", line))
        if in_registry:
            lines.append(line)
    return "\n".join(lines).encode()


class DiagnosticCapture:
    def __init__(self, secrets=(), seconds=DIAGNOSTIC_SECONDS):
        self.deadline = time.monotonic() + seconds
        self.secrets = secrets
        self.addresses = {}

    def output(self, raw):
        text = redact_values(raw, secrets=self.secrets)
        text = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1[REDACTED]@", text)
        text = re.sub(
            r"(?im)(\b(?:username|password|identitytoken|registrytoken)\s*[:=]\s*).+$",
            r"\1[REDACTED]",
            text,
        )
        text = re.sub(
            r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----",
            "[REDACTED]",
            text,
            flags=re.S,
        )

        def hide_address(match):
            value = match[0]
            try:
                if ipaddress.IPv4Address(value).is_loopback:
                    return value
            except ipaddress.AddressValueError:
                return value
            return self.addresses.setdefault(value, f"[ip-{len(self.addresses) + 1}]")

        text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", hide_address, text)
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
        encoded = text.encode("utf-8")
        return {
            "text": encoded[:DIAGNOSTIC_OUTPUT_BYTES].decode("utf-8", errors="ignore"),
            "truncated": len(encoded) > DIAGNOSTIC_OUTPUT_BYTES,
        }

    def run(self, *argv, timeout=15, filter_stdout=None):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            return {"status": "budget_exhausted"}, b""
        try:
            result = subprocess.run(
                list(map(str, argv)),
                check=False,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=min(timeout, remaining),
            )
        except subprocess.TimeoutExpired as error:
            status, code = "timeout", None
            stdout, stderr = error.stdout or b"", error.stderr or b""
        except OSError:
            return {"status": "unavailable"}, b""
        else:
            code = result.returncode
            status = "pass" if code == 0 else "failed"
            stdout, stderr = result.stdout, result.stderr
        row = {
            "status": status,
            "exit_code": code,
            "stdout": self.output(filter_stdout(stdout) if filter_stdout else stdout),
            "stderr": self.output(stderr),
        }
        return row, stdout


def call(*argv, **kwargs):
    result = subprocess.run(
        list(map(str, argv)),
        check=False,
        capture_output=True,
        timeout=kwargs.pop("timeout", 120),
        **kwargs,
    )
    if result.returncode:
        tail = result.stderr.decode("utf-8", errors="replace")[-2000:]
        raise RuntimeError(f"{Path(argv[0]).name} exited {result.returncode}: {tail}")
    return result.stdout


def save_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def write_gateway_config(work, credential):
    save_json(
        work / "tenants.json",
        {
            "tenants": [
                {
                    "tenant_id": "smoke",
                    "credential_sha256": hashlib.sha256(
                        credential.encode()
                    ).hexdigest(),
                    "models": ["mock-model"],
                    "max_request_bytes": 65536,
                    "max_output_tokens": 16,
                    "request_rate_limit": 50,
                    "request_rate_window_ms": 1000,
                    "max_concurrent": 16,
                }
            ]
        },
    )
    (work / "cache-salt.secret").write_bytes(
        base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=")
    )


def download(pin):
    with urllib.request.urlopen(pin["url"], timeout=90) as response:
        blob = response.read(100 * 1024**2 + 1)
    if hashlib.sha256(blob).hexdigest() != pin["sha256"]:
        raise ValueError("tool checksum mismatch")
    return blob


def poll(read, timeout, reason):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if value := read():
            return value
        time.sleep(0.5)
    raise TimeoutError(reason)


def runtime_image(pod, image):
    """Match the configured digest and the running manifest or config identity."""
    containers = pod.get("spec", {}).get("containers", [])
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    spec = next((row for row in containers if row["name"] == "gateway"), {})
    current = next((row for row in statuses if row["name"] == "gateway"), {})
    if (
        spec.get("image") != image["reference"]
        or not current.get("ready")
        or current.get("state", {}).get("running") is None
    ):
        return None
    remote = current.get("imageID", "").split("@")[-1].split("://")[-1]
    if remote not in {
        image["reference"].split("@")[1],
        image.get("platform_digest"),
        image["config_digest"],
    }:
        return None
    return remote


def registry_image(port, repository, tag):
    def read(key):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        try:
            connection.request(
                "GET",
                f"/v2/{repository}/manifests/{key}",
                headers={"Accept": MANIFEST_TYPES},
            )
            with connection.getresponse() as response:
                data = response.read(2 * 1024**2 + 1)
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                if (
                    response.status != 200
                    or response.getheader("Docker-Content-Digest") != digest
                ):
                    raise ValueError("local registry manifest digest mismatch")
                return json.loads(data), digest
        finally:
            connection.close()

    top, digest = read(tag)
    platform_digest = digest
    if "manifests" in top:
        (child,) = [
            row["digest"]
            for row in top["manifests"]
            if row.get("platform", {}).get("os") == "linux"
            and row["platform"].get("architecture") == "amd64"
        ]
        if not DIGEST.fullmatch(child):
            raise ValueError("invalid platform digest")
        top, platform_digest = read(child)
        if child != platform_digest:
            raise ValueError("platform manifest digest mismatch")
    config = top["config"]["digest"]
    if not DIGEST.fullmatch(config):
        raise ValueError("invalid image config digest")
    return digest, platform_digest, config


def verify_cpu_chart(rendered):
    references = set()
    for resource in yaml.safe_load_all(rendered):
        if not resource:
            continue
        if resource["kind"] == "DaemonSet":
            raise ValueError("the smoke chart must not deploy a device DaemonSet")
        if resource["kind"] not in {"Deployment", "StatefulSet"}:
            continue
        pod = resource["spec"]["template"]["spec"]
        if pod.get("nodeSelector", {}).get("m5-role") != "cpu":
            raise ValueError("the smoke chart must use CPU nodes")
        for container in pod["containers"]:
            for resources in container.get("resources", {}).values():
                if any(name.startswith("nvidia.com/") for name in resources):
                    raise ValueError("the smoke chart must not request a GPU")
            references.add(container["image"])
    return references


def collector_image():
    compose = yaml.safe_load((OBSERVABILITY / "compose.yaml").read_bytes())
    return compose["services"]["otel-collector"]["image"]


def stream(port, credential, cafile, *, cancel=False):
    conn = http.client.HTTPSConnection(
        "127.0.0.1",
        port,
        timeout=12,
        context=ssl.create_default_context(cafile=str(cafile)),
    )
    payload = {
        "model": "mock-model",
        "messages": [{"role": "user", "content": "streaming fixture"}],
        "stream": True,
    }
    try:
        conn.request(
            "POST",
            "/v1/chat/completions",
            json.dumps(payload),
            {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + credential,
                "Connection": "close",
            },
        )
        with conn.getresponse() as response:
            trace_id = response.getheader("X-Trace-ID", "")
            if (
                response.status != 200
                or not TRACE.fullmatch(trace_id)
                or not response.getheader("Content-Type", "").startswith(
                    "text/event-stream"
                )
            ):
                raise ValueError(
                    f"authenticated smoke response refused: HTTP {response.status}"
                )
            content = 0
            usage = False
            for _ in range(80):
                line = response.readline(32768)
                if not line or line.startswith(b"event: error"):
                    break
                if line.rstrip() == b"data: [DONE]":
                    if content and usage and not cancel:
                        return {
                            "status": 200,
                            "content_events": content,
                            "done": True,
                            "trace_id": trace_id,
                        }
                    break
                if line.startswith(b"data: "):
                    item = json.loads(line[6:])
                    content += sum(
                        bool(choice.get("delta", {}).get("content"))
                        for choice in item.get("choices", [])
                    )
                    usage |= bool(item.get("usage"))
                    if cancel and content:
                        return {
                            "status": 200,
                            "content_events": content,
                            "done": False,
                            "trace_id": trace_id,
                        }
            raise ValueError("stream did not reach its expected terminal boundary")
    finally:
        conn.close()


def metric_counts(raw):
    counts = {}
    for metric in (name + "_count" for name in METRICS[:2]):
        for outcome in ("completed", "client_cancelled"):
            match = re.search(
                rf'(?m)^{metric}\{{tenant="smoke",outcome="{outcome}",policy="round_robin"\}} (\d+)$',
                raw,
            )
            counts[metric + ":" + outcome] = int(match[1]) if match else 0
    match = re.search(
        r'(?m)^inference_gateway_request_slo_met_total\{tenant="smoke",outcome="completed",policy="round_robin"\} (\d+)$',
        raw,
    )
    counts["slo_met"] = int(match[1]) if match else 0
    return counts


def matching_trace(log, trace_id):
    for span in re.split(r"(?m)^\s*Span #\d+\s*$", log):
        fields = dict(
            re.findall(
                r"(?m)^\s*(Trace ID|ID|Name|Kind|Start time|End time)\s*:\s*(\S.*?)\s*$",
                span,
            )
        )
        if fields.get("Trace ID") != trace_id:
            continue
        if (
            fields.get("Name") != "chat.completions"
            or fields.get("Kind", "").lower() != "server"
        ):
            continue
        if (
            not re.fullmatch(r"[0-9a-f]{16}", fields.get("ID", ""))
            or not fields.get("Start time")
            or not fields.get("End time")
        ):
            continue
        if "inference.terminal.cause: Str(completed)" not in span:
            continue
        return {
            "trace_id": trace_id,
            "span_id": fields["ID"],
            "name": fields["Name"],
            "kind": fields["Kind"],
            "start": fields["Start time"],
            "end": fields["End time"],
            "terminal_outcome": "completed",
            "source": "OTLP/HTTP collector",
        }
    return None


class Rehearsal:
    def __init__(self, work, output, candidate, baseline):
        self.work = work
        self.output = output
        self.cluster = "stream-smoke-" + secrets.token_hex(4)
        self.node = self.cluster + "-control-plane"
        self.registry = self.cluster + "-registry"
        self.namespace = "mti-m5-" + self.cluster
        self.kubeconfig = work / "kubeconfig"
        self.credential = secrets.token_urlsafe(32)
        self.cert = work / "tls.crt"
        self.owned_cluster = self.owned_registry = False
        self.registry_hosts_path = None
        self.pull_references = ()
        self.receipt = {
            "candidate": candidate,
            "baseline": baseline,
            "stages": [],
            "complete": False,
        }
        self.tags = []

    @contextmanager
    def stage(self, name):
        entry = {"name": name}
        self.receipt["stages"].append(entry)
        started = time.monotonic()
        try:
            yield entry
            entry["status"] = "PASS"
        except BaseException as exc:
            entry.update(status="FAILED", error=type(exc).__name__)
            if isinstance(exc, Exception) and self.owned_cluster and name != "teardown":
                try:
                    entry["diagnostics"] = self.capture_diagnostics(name)
                except Exception as diagnostic_error:
                    entry["diagnostics_error"] = type(diagnostic_error).__name__
            raise
        finally:
            entry["elapsed_s"] = round(time.monotonic() - started, 3)
            save_json(self.output / "receipt.json", self.receipt)

    def kubectl_argv(self, *args):
        return (
            self.work / "kubectl",
            "--kubeconfig",
            self.kubeconfig,
            "-n",
            self.namespace,
            *args,
        )

    def k(self, *args, **kwargs):
        return call(*self.kubectl_argv(*args), **kwargs)

    def helm(self, *args, **kwargs):
        return call(
            self.work / "helm",
            "--kubeconfig",
            self.kubeconfig,
            "-n",
            self.namespace,
            *args,
            **kwargs,
        )

    def tools(self):
        for tool in ("kind", "kubectl"):
            path = self.work / tool
            path.write_bytes(download(PINS[tool]))
            path.chmod(0o755)
        with tarfile.open(fileobj=io.BytesIO(download(HELM))) as archive:
            (self.work / "helm").write_bytes(
                archive.extractfile("linux-amd64/helm").read()
            )
        (self.work / "helm").chmod(0o755)
        self.helm("version", "--short")
        call(self.work / "kubectl", "version", "--client", "--output=json")

    def create(self):
        if (
            self.cluster
            in call(self.work / "kind", "get", "clusters").decode().splitlines()
        ):
            raise ValueError("cluster name is already in use")
        self.owned_cluster = True
        config = self.work / "kind.json"
        save_json(config, kind_config())
        call(
            self.work / "kind",
            "create",
            "cluster",
            "--name",
            self.cluster,
            "--config",
            config,
            "--kubeconfig",
            self.kubeconfig,
            "--image",
            PINS["node_image"],
            "--wait",
            "180s",
            timeout=280,
        )
        node = self.node
        self.k("label", "node", node, "m5-role=cpu")
        taints = (
            json.loads(self.k("get", "node", node, "-o", "json"))["spec"].get("taints")
            or []
        )
        control_plane = "node-role.kubernetes.io/control-plane"
        if any(item["key"] == control_plane for item in taints):
            self.k("taint", "node", node, control_plane + "-")
        self.owned_registry = True
        call(
            "docker",
            "run",
            "-d",
            "--name",
            self.registry,
            "--network",
            "kind",
            "-p",
            "127.0.0.1::5000",
            REGISTRY,
            timeout=180,
        )
        match = re.fullmatch(
            r"127\.0\.0\.1:(\d+)\s*",
            call("docker", "port", self.registry, "5000/tcp").decode(),
        )
        if not match:
            raise ValueError("registry is not bound to one loopback port")
        self.registry_address = "localhost:" + match[1]
        self.registry_port = int(match[1])
        hosts = f"{REGISTRY_CONFIG_DIR}/{self.registry_address}"
        self.registry_hosts_path = hosts + "/hosts.toml"
        mirror = registry_hosts(self.registry)
        call("docker", "exec", node, "mkdir", "-p", hosts)
        call(
            "docker",
            "exec",
            "-i",
            node,
            "tee",
            self.registry_hosts_path,
            input=mirror.encode(),
        )
        if (
            call("docker", "exec", node, "cat", self.registry_hosts_path)
            != mirror.encode()
        ):
            raise ValueError("registry mirror readback mismatch")
        effective = registry_config(
            call("docker", "exec", node, "containerd", "config", "dump")
        )
        config_path = rb"config_path\s*=\s*['\"]" + REGISTRY_CONFIG_DIR.encode() + rb"['\"]"
        if not re.search(config_path, effective):
            raise ValueError("containerd registry config path readback mismatch")

    def diagnostic_capture(self, **kwargs):
        salt = self.work / "cache-salt.secret"
        private_values = [self.credential]
        if salt.is_file():
            private_values.append(salt.read_text(encoding="ascii").strip())
        return DiagnosticCapture(private_values, **kwargs)

    def pull_images(self, row):
        capture = self.diagnostic_capture(seconds=720)
        row["pulls"] = []
        for reference in self.pull_references:
            result, _ = capture.run(
                "docker", "exec", self.node, "crictl", "pull", reference, timeout=120
            )
            row["pulls"].append({"reference": reference, **result})
            if result["status"] != "pass":
                stderr = result.get("stderr", {}).get("text") or "(no stderr)"
                raise RuntimeError(
                    f"node image pull {result['status']} for {reference}: {stderr}"
                )

    def capture_diagnostics(self, stage):
        capture = self.diagnostic_capture()

        def node(*args, **kwargs):
            return capture.run("docker", "exec", self.node, *args, **kwargs)[0]

        listing, raw = capture.run(*self.kubectl_argv("get", "pods", "-o", "json"))
        # Read object status in memory. Store the targeted describe and events,
        # never the full pod specs with arbitrary environment values.
        pod_list = {"status": listing["status"]}
        if listing["status"] != "pass":
            pod_list["stderr"] = listing.get("stderr")
        try:
            pods = json.loads(raw)["items"] if listing["status"] == "pass" else []
        except (ValueError, KeyError, TypeError):
            pod_list["status"], pods = "invalid_json", []
        references = set()
        nonready = []
        for pod in pods:
            if any(
                row.get("type") == "Ready" and row.get("status") == "True"
                for row in (pod.get("status") or {}).get("conditions") or []
            ):
                continue
            name = pod["metadata"]["name"]
            spec = pod["spec"]
            references.update(
                container.get("image")
                for field in ("containers", "initContainers")
                for container in spec.get(field) or []
            )
            describe, _ = capture.run(
                *self.kubectl_argv("describe", "pod", name, "--show-events=false")
            )
            events, _ = capture.run(
                *self.kubectl_argv(
                    "get", "events", "--field-selector",
                    f"involvedObject.kind=Pod,involvedObject.name={name}", "-o", "wide",
                )
            )
            nonready.append({"pod": name, "describe": describe, "events": events})
        receipt = {
            "stage": stage,
            "pod_list": pod_list,
            "non_ready_pods": nonready,
            "containerd_registry": node(
                "containerd", "config", "dump", filter_stdout=registry_config
            ),
            "registry_dns": node("getent", "hosts", self.registry),
            "hosts_toml": (
                node("cat", self.registry_hosts_path)
                if self.registry_hosts_path else {"status": "not_written"}
            ),
            "containerd_journal": node(
                "journalctl", "-u", "containerd", "--lines=200", "--no-pager"
            ),
            "pulls": [],
        }
        # A failed pre-pull already contains the original node-side stderr in
        # its stage receipt. Keep it as the only attempt at that point.
        if stage != "registry-prepull":
            selected = [ref for ref in self.pull_references if ref in references]
            for reference in selected or self.pull_references:
                receipt["pulls"].append(
                    {"reference": reference, **node("crictl", "pull", reference, timeout=25)}
                )
        name = f"diagnostics-{stage}.json"
        save_json(self.output / name, receipt)
        return name

    def build(self, role, revision=None):
        folder = self.work / role
        folder.mkdir()
        repository = f"{self.registry_address}/{role}"
        tag = repository + ":" + (revision or "fixture")
        self.tags.append(tag)
        if revision:
            source = folder / "source"
            source.mkdir()
            bundle = call(
                "git",
                "archive",
                revision,
                "--",
                "go.mod",
                "go.sum",
                "cmd",
                "internal",
                "deploy/k8s/gateway.Dockerfile",
                cwd=ROOT,
            )
            with tarfile.open(fileobj=io.BytesIO(bundle)) as archive:
                archive.extractall(source, filter="data")
            call(
                "go",
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-o",
                folder / "gateway",
                "./cmd/gateway",
                cwd=source,
                env={
                    **os.environ,
                    "CGO_ENABLED": "0",
                    "GOOS": "linux",
                    "GOARCH": "amd64",
                },
                timeout=360,
            )
            dockerfile = source / "deploy/k8s/gateway.Dockerfile"
        else:
            dockerfile = folder / "Dockerfile"
            (folder / "clock.py").write_bytes(
                (
                    ROOT / "python/src/inference_platform/inf060_eks_clock.py"
                ).read_bytes()
            )
            dockerfile.write_text(
                f"FROM {PINS['python_image']}\nCOPY clock.py /clock.py\nUSER 65532:65532\n",
                encoding="utf-8",
            )
        # Separate the small Docker build context from the Git source archive.
        context = folder / "context"
        context.mkdir()
        asset = "gateway" if revision else "clock.py"
        (folder / asset).replace(context / asset)
        build = ["docker", "build", "-f", dockerfile, "-t", tag]
        if revision:
            build.extend(["--label", f"org.opencontainers.image.revision={revision}"])
        call(*build, context, timeout=240)
        call("docker", "push", tag, timeout=180)
        digest, platform_digest, config = registry_image(
            self.registry_port, role, revision or "fixture"
        )
        return {
            "commit": revision,
            "tag": tag,
            "reference": repository + "@" + digest,
            "platform_digest": platform_digest,
            "config_digest": config,
        }

    def apply(self, *objects):
        self.k(
            "apply",
            "-f",
            "-",
            input=json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "List",
                    "items": objects,
                }
            ).encode(),
        )

    def fixtures(self):
        self.k("create", "namespace", self.namespace)
        call(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-days",
            "1",
            "-keyout",
            self.work / "tls.key",
            "-out",
            self.cert,
        )
        self.k(
            "create",
            "secret",
            "tls",
            "gateway-tls",
            "--key",
            self.work / "tls.key",
            "--cert",
            self.cert,
        )
        write_gateway_config(self.work, self.credential)
        self.k(
            "create",
            "secret",
            "generic",
            "gateway-config",
            "--from-file",
            self.work / "tenants.json",
            "--from-file",
            self.work / "cache-salt.secret",
        )
        self.k(
            "create",
            "configmap",
            "mock-engine",
            "--from-file=engine.py=" + str(ROOT / "scripts/inf054_kind_engine.py"),
        )
        collector = collector_image()
        config = yaml.safe_load((OBSERVABILITY / "otel-collector.yaml").read_bytes())
        config["exporters"]["debug"]["verbosity"] = "detailed"
        save_json(self.work / "collector.json", config)
        self.k(
            "create",
            "configmap",
            "trace-collector",
            "--from-file=config.yaml=" + str(self.work / "collector.json"),
        )
        labels = {"app": "trace-collector"}
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "trace-collector"},
                "spec": {"selector": labels, "ports": [{"port": 4318}]},
            },
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "trace-collector"},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": labels},
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": {
                            "automountServiceAccountToken": False,
                            "containers": [
                                {
                                    "name": "collector",
                                    "image": collector,
                                    "args": ["--config=/config/config.yaml"],
                                    "ports": [{"containerPort": 4318}],
                                    "readinessProbe": {"tcpSocket": {"port": 4318}},
                                    "volumeMounts": [
                                        {
                                            "name": "config",
                                            "mountPath": "/config",
                                            "readOnly": True,
                                        }
                                    ],
                                }
                            ],
                            "volumes": [
                                {
                                    "name": "config",
                                    "configMap": {"name": "trace-collector"},
                                }
                            ],
                        },
                    },
                },
            },
        )
        self.k(
            "rollout",
            "status",
            "deployment/trace-collector",
            "--timeout=120s",
            timeout=130,
        )

    def values(self, image, mock):
        defaults = yaml.safe_load((CHART / "values.yaml").read_bytes())
        overrides = {
            "ADMISSION_CAPACITY_MODE": "fixed",
            "OTEL_SDK_DISABLED": "false",
            "OTEL_TRACES_EXPORTER": "otlp",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://trace-collector:4318/v1/traces",
            "GATEWAY_INF060_OBSERVATIONS": "false",
        }
        env = [
            item for item in defaults["gateway"]["env"] if item["name"] not in overrides
        ]
        env.extend({"name": key, "value": value} for key, value in overrides.items())
        values = {
            "namespace": self.namespace,
            "manageNamespace": False,
            "gatewayImage": image["reference"],
            "clientImage": mock["reference"],
            "engineReplicas": 1,
            "devicePlugin": {"enabled": False},
            "gateway": {"replicas": 1, "env": env},
            "clock": {"command": ["python", "-u", "/clock.py"]},
            "engine": {
                "nodeRole": "cpu",
                "mockConfigMap": "mock-engine",
                "image": mock["reference"],
                "command": ["python", "-u", "/mock/engine.py"],
                "args": [],
                "env": [],
                "resources": {
                    "requests": {
                        "cpu": "100m",
                        "memory": "64Mi",
                        "nvidia.com/gpu": None,
                    },
                    "limits": {"cpu": "1", "memory": "256Mi", "nvidia.com/gpu": None},
                },
            },
        }
        return json.dumps(values).encode()

    def verify_gateway(self, image, previous_uid=None):
        latest = []

        def read():
            pods = json.loads(
                self.k(
                    "get",
                    "pods",
                    "-l",
                    "app in (gateway,vllm)",
                    "-o",
                    "json",
                    timeout=15,
                )
            )["items"]
            latest[:] = pods
            for pod in pods:
                if pod["metadata"]["labels"]["app"] != "gateway":
                    continue
                uid = pod["metadata"]["uid"]
                if uid != previous_uid and (identity := runtime_image(pod, image)):
                    return {
                        "reference": image["reference"],
                        "running_digest": identity,
                        "uid": uid,
                    }
            return None

        try:
            return poll(
                read, 155, "expected running gateway image did not become Ready"
            )
        except TimeoutError:
            summary = []
            for pod in latest:
                status = pod.get("status") or {}
                containers = []
                for container in status.get("containerStatuses") or []:
                    state, details = next(
                        iter(container.get("state", {}).items()), ("unknown", {})
                    )
                    reason = details.get("reason", "")
                    containers.append(
                        {
                            "name": container["name"],
                            "ready": container["ready"],
                            "restarts": container["restartCount"],
                            "state": state,
                            "reason": reason
                            if re.fullmatch(r"[A-Za-z0-9]{1,64}", reason)
                            else None,
                            "exit_code": details.get("exitCode"),
                        }
                    )
                summary.append(
                    {
                        "role": pod["metadata"]["labels"]["app"],
                        "phase": status.get("phase"),
                        "containers": containers,
                    }
                )
            save_json(self.output / "gateway-readiness-failure.json", summary)
            raise

    def replace_gateway(self, image, previous):
        actual = json.loads(self.k("get", "statefulset", "gateway", "-o", "json"))
        spec = actual["spec"]
        if (
            spec["updateStrategy"]["type"] != "OnDelete"
            or spec["template"]["spec"]["containers"][0]["image"] != image["reference"]
        ):
            raise ValueError("Helm revision did not set the expected gateway image")
        self.k("delete", "pod", "gateway-0", "--timeout=90s", timeout=100)
        return self.verify_gateway(image, previous["uid"])

    @contextmanager
    def forward(self, resource, port):
        with (self.work / "forward.log").open("w+b") as log:
            process = subprocess.Popen(
                [
                    str(self.work / "kubectl"),
                    "--kubeconfig",
                    str(self.kubeconfig),
                    "-n",
                    self.namespace,
                    "port-forward",
                    "--address=127.0.0.1",
                    resource,
                    f":{port}",
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:

                def ready():
                    if process.poll() is not None:
                        raise RuntimeError("kubectl port-forward exited")
                    match = re.search(
                        rb"Forwarding from 127\.0\.0\.1:(\d+)",
                        Path(log.name).read_bytes(),
                    )
                    return int(match[1]) if match else None

                yield poll(ready, 20, "local port forward did not open")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

    def smoke(self):
        self.k(
            "rollout",
            "status",
            "deployment/streaming-ingress",
            "--timeout=120s",
            timeout=130,
        )
        with self.forward("service/streaming-ingress", 8443) as port:
            success = [stream(port, self.credential, self.cert) for _ in range(2)]
            cancelled = stream(port, self.credential, self.cert, cancel=True)
        return {"completed": success, "cancelled": cancelled}

    def measure_metrics(self, row):
        with self.forward("pod/gateway-0", 8080) as port:

            def scrape():
                limit = 512 * 1024
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/metrics", timeout=5
                ) as reply:
                    raw = reply.read(limit + 1)
                if len(raw) > limit:
                    raise ValueError("live metrics scrape exceeds the output cap")
                counts = metric_counts(raw.decode())
                expected = {
                    name + "_count:" + outcome: n
                    for name in METRICS[:2]
                    for outcome, n in (("completed", 2), ("client_cancelled", 1))
                }
                if (
                    all(counts[key] == n for key, n in expected.items())
                    and counts["slo_met"] == 2
                ):
                    return raw, counts
                return None

            raw, counts = poll(
                scrape,
                30,
                "scrape did not show two completions and one content-bearing cancellation",
            )
        (self.output / "gateway-metrics.prom").write_bytes(raw)
        row.update(
            metrics_counts=counts,
            scrape_bytes=len(raw),
            scrape_sha256=hashlib.sha256(raw).hexdigest(),
        )
        self.k(
            "rollout", "status", "deployment/telemetry", "--timeout=120s", timeout=130
        )
        tool = (
            "deployment/telemetry",
            "-c",
            "prometheus",
            "--",
            "/bin/promtool",
        )
        version = (
            self.k("exec", *tool, "--version", timeout=15).decode().splitlines()[0]
        )
        if not version.startswith("promtool, version 3.13.0 "):
            raise ValueError("unexpected pinned promtool version")
        self.k("exec", "-i", *tool, "check", "metrics", input=raw, timeout=15)
        row.update(promtool_version=version, promtool_exit_code=0)

    def collect_trace(self, trace_id):
        trace = poll(
            lambda: matching_trace(
                self.k(
                    "logs", "deployment/trace-collector", "--tail=400", timeout=10
                ).decode(),
                trace_id,
            ),
            35,
            "completed smoke span absent from the OTLP collector",
        )
        save_json(self.output / "gateway-trace.json", trace)
        return {"trace_matched": True, "trace_id": trace["trace_id"]}

    def cleanup(self, row):
        failures = []
        if self.owned_cluster:
            try:
                call(
                    self.work / "kind",
                    "delete",
                    "cluster",
                    "--name",
                    self.cluster,
                    "--kubeconfig",
                    self.kubeconfig,
                    timeout=100,
                )
            except (RuntimeError, subprocess.TimeoutExpired):
                failures.append("kind-delete")
        if self.owned_registry:
            try:
                visible = call(
                    "docker", "ps", "-aq", "--filter", f"name=^/{self.registry}$"
                ).strip()
                if visible:
                    call("docker", "rm", "-fv", self.registry)
            except (RuntimeError, subprocess.TimeoutExpired):
                failures.append("registry-remove")
        for tag in self.tags:
            try:
                if call("docker", "image", "ls", "-q", tag).strip():
                    call("docker", "image", "rm", tag)
            except (RuntimeError, subprocess.TimeoutExpired):
                failures.append("local-image-remove")
        if not self.owned_cluster:
            return
        clusters = call(self.work / "kind", "get", "clusters").decode().splitlines()
        remaining = call(
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=io.x-k8s.kind.cluster={self.cluster}",
        ).strip()
        registry = call(
            "docker", "ps", "-aq", "--filter", f"name=^/{self.registry}$"
        ).strip()
        row.update(
            cluster_present=self.cluster in clusters,
            kind_nodes_remaining=len(remaining.splitlines()),
            registry_remaining=len(registry.splitlines()),
            cleanup_errors=failures,
        )
        if row["cluster_present"] or remaining or registry or failures:
            raise ValueError("ephemeral teardown did not verify")

    def run(self):
        try:
            with self.stage("pinned-tools"):
                self.tools()
            with self.stage("kind-and-registry"):
                self.create()
            with self.stage("build-and-bind-images") as row:
                baseline, candidate, mock = (
                    self.build("baseline", self.receipt["baseline"]),
                    self.build("candidate", self.receipt["candidate"]),
                    self.build("mock"),
                )
                if (
                    baseline["reference"].split("@")[1]
                    == candidate["reference"].split("@")[1]
                ):
                    raise ValueError("baseline and candidate have the same manifest")
                row["images"] = {
                    "baseline": baseline,
                    "candidate": candidate,
                    "mock": mock,
                }
            with self.stage("helm-cpu-render") as row:
                references = {collector_image()}
                for image in (baseline, candidate):
                    rendered = self.helm(
                        "template", RELEASE, CHART, "-f", "-",
                        input=self.values(image, mock),
                    )
                    references.update(verify_cpu_chart(rendered))
                local = [image["reference"] for image in (baseline, candidate, mock)]
                if not all(
                    "@" in ref and DIGEST.fullmatch(ref.split("@")[-1])
                    for ref in references | set(local)
                ):
                    raise ValueError("registry pre-pull requires digest pins")
                self.pull_references = (*local, *sorted(references - set(local)))
                row["pinned_references"] = list(self.pull_references)
            with self.stage("registry-prepull") as row:
                self.pull_images(row)
            with self.stage("fixtures-and-collector"):
                self.fixtures()
            with self.stage("helm-install-baseline") as row:
                self.helm(
                    "install",
                    RELEASE,
                    CHART,
                    "-f",
                    "-",
                    "--timeout",
                    "2m",
                    input=self.values(baseline, mock),
                )
                installed = self.verify_gateway(baseline)
                row["running"] = {
                    key: value for key, value in installed.items() if key != "uid"
                }
            with self.stage("helm-upgrade-candidate") as row:
                self.helm(
                    "upgrade",
                    RELEASE,
                    CHART,
                    "-f",
                    "-",
                    "--timeout",
                    "2m",
                    input=self.values(candidate, mock),
                )
                upgraded = self.replace_gateway(candidate, installed)
                row["running"] = {
                    key: value for key, value in upgraded.items() if key != "uid"
                }
            observation_errors = []
            streams = None
            try:
                with self.stage("candidate-streams") as row:
                    streams = self.smoke()
                    row.update(streams)
            except Exception as error:
                observation_errors.append(error)
            if streams:
                try:
                    with self.stage("live-promtool") as row:
                        self.measure_metrics(row)
                except Exception as error:
                    observation_errors.append(error)
                try:
                    with self.stage("otel-trace") as row:
                        row.update(
                            self.collect_trace(streams["completed"][0]["trace_id"])
                        )
                except Exception as error:
                    observation_errors.append(error)
            with self.stage("helm-rollback") as row:
                self.helm("rollback", RELEASE, "1", "--timeout", "2m")
                rolled_back = self.replace_gateway(baseline, upgraded)
                row["running"] = {
                    key: value for key, value in rolled_back.items() if key != "uid"
                }
                row["baseline_restored"] = (
                    rolled_back["running_digest"] == installed["running_digest"]
                )
                if not row["baseline_restored"]:
                    raise ValueError(
                        "rollback runtime identity did not match initial installation"
                    )
            with self.stage("helm-uninstall"):
                self.helm(
                    "uninstall",
                    RELEASE,
                    "--wait=watcher",
                    "--cascade",
                    "foreground",
                    "--timeout",
                    "2m",
                    timeout=135,
                )
                remaining = json.loads(self.helm("list", "-o", "json"))
                if any(item["name"] == RELEASE for item in remaining):
                    raise ValueError("Helm release remains")
            if observation_errors:
                raise RuntimeError(
                    "candidate validation failed"
                ) from observation_errors[0]
        finally:
            with self.stage("teardown") as row:
                self.cleanup(row)
        self.receipt["complete"] = True
        save_json(self.output / "receipt.json", self.receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    for revision in (args.baseline, args.candidate):
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            parser.error("use full Git commit SHAs")
    head = call("git", "rev-parse", "HEAD", cwd=ROOT).decode().strip()
    if head != args.candidate or args.baseline == args.candidate:
        parser.error(
            "candidate must be the checked-out commit and differ from baseline"
        )
    call("git", "merge-base", "--is-ancestor", args.baseline, args.candidate, cwd=ROOT)
    for name in tuple(os.environ):
        if name.startswith("AWS_"):
            del os.environ[name]
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    # Every cluster command uses the isolated kubeconfig created in the work dir.
    os.environ.pop("KUBECONFIG", None)
    os.environ.pop("DOCKER_HOST", None)
    os.environ["DOCKER_CONTEXT"] = "default"
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    os.environ.pop("KIND_EXPERIMENTAL_DOCKER_NETWORK", None)
    signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="kind-deploy-") as folder:
        Rehearsal(Path(folder), args.output, args.candidate, args.baseline).run()


if __name__ == "__main__":
    main()
