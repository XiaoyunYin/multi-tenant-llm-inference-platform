"""Portable TCP Kubernetes fixture shared by the cluster tests."""

import copy
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from inf037b_eks_supervisor_worker import FileJournal
from test_inf037b_eks_probe import component_owner

from inference_platform.inf037b_archive import encode, strict_json
from inference_platform.inf037b_capture_inventory import wire_files
from inference_platform.inf037b_eks_cluster import (
    SETUP_ORDER,
    ClusterRuntime,
    pod_path,
)
from inference_platform.inf037b_eks_commands import EKSCommandFactory
from inference_platform.inf037b_eks_placement import PlacementAPI
from inference_platform.inf037b_live import LifecycleReceiptProducer


class ClusterFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.now = 1000
        self.after_write = None
        self.delete_pending = self.ignore_delete = False
        self.uid_serial = 0
        self.drop = False
        self.drop_write = False
        self.conflict = False
        self.census_partial = False
        self.gets = []
        self.writes = []
        self.wire = []
        self.binding = {"session_id": "s", "C_ms": 0, "D_session_ms": 18000000, "t0_ms": 0}
        self.pins = dict.fromkeys(
            ("configuration", "model", "runtime", "metric_semantics"), "a" * 64
        )
        self.config = {
            "cluster_path": "/api/v1/namespaces/kube-system",
            "cluster_uid": "cluster-uid",
            "namespace": "unit",
            "nodes": {
                str(i): {"name": "node" + str(i), "uid": "node-uid" + str(i)} for i in (0, 1)
            },
            "slots": {str(i): {"name": "engine-" + str(i)} for i in (0, 1)},
        }

        def meta(name, uid):
            return {"name": name, "uid": uid, "resourceVersion": "1"}

        self.objects = {
            self.config["cluster_path"]: {
                "kind": "Namespace",
                "metadata": meta("kube-system", "cluster-uid"),
            }
        }
        for i in (0, 1):
            self.objects["/api/v1/nodes/node" + str(i)] = {
                "kind": "Node",
                "metadata": meta("node" + str(i), "node-uid" + str(i)),
                "status": {"allocatable": {"memory": "24Gi"}},
            }
            self.objects[pod_path("unit", "engine-" + str(i))] = {
                "kind": "Pod",
                "metadata": dict(
                    meta("engine-" + str(i), "engine-uid" + str(i)),
                    labels={
                        "inf037b-session": "s",
                        "inf037b-slot": str(i),
                        "inf037b-role": "system",
                    },
                ),
                "spec": {
                    "nodeName": "node" + str(i),
                    "containers": [
                        {
                            "name": "vllm",
                            "command": ["/engine"],
                            "args": [],
                            "resources": {
                                "requests": {"memory": "1Gi"},
                                "limits": {"nvidia.com/gpu": "1"},
                            },
                        }
                    ],
                },
                "status": {"phase": "Running", "containerStatuses": []},
            }
        self.owner = self.owner_case("setup")
        self.row5_owner = self.owner_case("setup")
        self.cold_owner = self.owner_case("setup")
        self.cached_owner = self.owner_case("setup")
        self.campaign = self.owner_case(1)
        self.sealed_checkpoint = self.checkpoint()
        self.context = {
            "operation_key": "driver:attempt:1",
            "operation_label": "attempt:1",
            "measurement_deadline_ms": 1000000,
            "input": {"attempt": 1},
        }
        self.cold = {"uid": "engine-uid0", "slot": 0, "node_uid": "node-uid0"}
        self.inputs = {
            "setup": {"pins": self.pins, "steps": {name: {"actions": []} for name in SETUP_ORDER}},
            "device": {},
            "startup": {
                "owner": self.owner,
                "lifecycle": LifecycleReceiptProducer(),
                "metrics": {
                    "0": {
                        "http": {"base": "http://127.0.0.1:1", "local_test": True},
                        "process_generation": "process",
                    }
                },
                "stop_event": threading.Event(),
            },
            "setup_runtime": {
                "owner": self.owner,
                "probe_owner": self.owner,
                "row5_owner": self.row5_owner,
                "row5": {"owner": self.row5_owner},
                "probe_runtime": lambda stop: {"original_stop": stop},
                "collect_inputs": lambda stop: {
                    "raw": b"test",
                    "fitness_raw": b"test",
                    "artifacts": {},
                },
            },
            "campaign_runtime": {
                "attempt:1": {
                    "owner": self.campaign,
                    "root": str(self.campaign.root),
                    "spec": {"attempt_index": 1, "target_slot": 0, "pre_end_ms": 1000},
                    "lifecycle": LifecycleReceiptProducer(),
                    "periodic": [],
                    "watches": {},
                    "clients": {},
                    "request_arguments": lambda offer: {},
                }
            },
            "campaign_actions": {"attempt:1": {"target_slot": 0, "effects": []}},
        }
        startup = self.inputs["startup"]
        self.inputs["startup"] = {
            "cold": {**startup, "owner": self.cold_owner},
            "node_cached": {**startup, "owner": self.cached_owner},
        }
        for i in (0, 1):
            producer = pod_path("unit", "device-agent-" + str(i))
            report = "/api/v1/namespaces/unit/configmaps/device-" + str(i)
            self.objects[producer] = {
                "kind": "Pod",
                "metadata": meta("device-agent-" + str(i), "agent-uid" + str(i)),
                "spec": {
                    "nodeName": "node" + str(i),
                    "serviceAccountName": "device-reader",
                    "containers": [{"image": "collector@sha256:" + "b" * 64}],
                },
            }
            receipt = {
                "schema": "inf037b-device-release-v1",
                "node_uid": "node-uid" + str(i),
                "producer_uid": "agent-uid" + str(i),
                "pins": self.pins,
                "device_ids": ["gpu" + str(i)],
                "complete": True,
                "allocations": [],
                "processes": [],
                "observation_ms": [900, 901],
            }
            self.objects[report] = {
                "metadata": meta("device-" + str(i), "report-uid" + str(i)),
                "data": {"receipt.json": encode(receipt).decode()},
            }
            self.inputs["device"][str(i)] = {
                "producer_pod_path": producer,
                "producer_uid": "agent-uid" + str(i),
                "service_account": "device-reader",
                "image": "collector@sha256:" + "b" * 64,
                "report_path": report,
                "device_ids": ["gpu" + str(i)],
            }
        self.config["objects"] = {
            "report" + str(i): {
                "path": self.inputs["device"][str(i)]["report_path"],
                "uid": "report-uid" + str(i),
            }
            for i in (0, 1)
        }
        case = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, value, status=200, drop=False):
                if drop:
                    self.close_connection = True
                    return
                data = encode(value)
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                case.gets.append(self.path)
                if case.drop:
                    case.drop = False
                    self.close_connection = True
                    return
                u = urlsplit(self.path)
                query = parse_qs(u.query)
                if query.get("watch") == ["true"]:
                    self.send_response(200)
                    self.end_headers()
                    pod = case.objects[pod_path("unit", "engine-0")]
                    self.wfile.write(encode({"type": "ADDED", "object": pod}))
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if u.path == "/api/v1/pods":
                    node = query["fieldSelector"][0].split("=", 1)[1]
                    pods = [
                        v
                        for v in case.objects.values()
                        if v.get("kind") == "Pod" and v["spec"].get("nodeName") == node
                    ]
                    return self.reply(
                        {
                            "metadata": {
                                "resourceVersion": "30",
                                "continue": "",
                                "remainingItemCount": int(case.census_partial),
                            },
                            "items": pods,
                        }
                    )
                if u.path == "/api/v1/namespaces/unit/pods":
                    return self.reply(
                        {
                            "metadata": {"resourceVersion": "30", "continue": ""},
                            "items": [
                                v
                                for v in case.objects.values()
                                if v.get("kind") == "Pod"
                                and v["metadata"]["name"].startswith("engine-")
                            ],
                        }
                    )
                if "endpointslices" in u.path:
                    return self.reply(
                        {"metadata": {"resourceVersion": "30", "continue": ""}, "items": []}
                    )
                if u.path not in case.objects:
                    return self.reply({"reason": "NotFound"}, 404)
                return self.reply(case.objects[u.path])

            def mutate(self, method):
                body = strict_json(self.rfile.read(int(self.headers["Content-Length"])))
                path = self.path
                if method == "POST":
                    path += "/" + body["metadata"]["name"]
                case.writes.append((method, path, copy.deepcopy(body)))
                before = case.objects.get(path)
                if case.conflict:
                    return self.reply({"reason": "Conflict"}, 409)
                if method in ("PUT", "DELETE"):
                    if before is None:
                        return self.reply({"reason": "NotFound"}, 404)
                    pre = body["metadata"] if method == "PUT" else body["preconditions"]
                    if "uid" not in pre or any(
                        pre[k] != before["metadata"][k]
                        for k in ("uid", "resourceVersion")
                        if k in pre
                    ):
                        return self.reply({"reason": "Conflict"}, 409)
                if method == "DELETE":
                    if case.delete_pending:
                        before["metadata"]["deletionTimestamp"] = "pending"
                    elif not case.ignore_delete:
                        del case.objects[path]
                    value = {"status": "Success"}
                else:
                    value = copy.deepcopy(body)
                    if method == "POST":
                        case.uid_serial += 1
                        value["metadata"].update(
                            uid="created-uid" + str(case.uid_serial), resourceVersion="1"
                        )
                    else:
                        value["metadata"]["resourceVersion"] = str(
                            int(before["metadata"]["resourceVersion"]) + 1
                        )
                    case.objects[path] = value
                if case.after_write is not None:
                    case.after_write(method, path, value)
                return self.reply(value, drop=case.drop_write)

            def do_PUT(self):
                self.mutate("PUT")

            def do_POST(self):
                self.mutate("POST")

            def do_DELETE(self):
                self.mutate("DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api = PlacementAPI(
            f"http://127.0.0.1:{self.server.server_port}",
            token=lambda: "test",
            clock=lambda: self.now,
            retain=lambda *a: self.wire.append(a),
            local_test=True,
        )
        self.journal = FileJournal(self.root / "cluster", {}, initialize=True)
        self.runtime = self.open()
        self.factory = SimpleNamespace(
            binding=self.binding,
            config={"pins": self.pins, "cluster_runtime": self.runtime},
            clock=lambda: self.now,
            implementations={},
            capture_spec=lambda role: {
                "binding": (
                    self.row5_owner if role == "row5_controls_and_restoration" else self.owner
                ).binding,
                "sources": (
                    self.row5_owner if role == "row5_controls_and_restoration" else self.owner
                ).sources,
            },
            port=SimpleNamespace(deadline=Mock()),
        )

    def owner_case(self, attempt):
        owner = component_owner(self)
        owner.attempt = attempt
        owner.stages = [1, 2, 3, 4, 5]
        owner.binding["pins"] = self.pins
        owner.binding["capture_inventory"] = {
            "schema": "inf037b-capture-inventory-v1",
            "sources": [{"name": n} for n in owner.sources],
            "wire_files": sorted(
                path for files in wire_files(owner.sources).values() for path in files.values()
            ),
        }
        owner.operation["body"]["binding"] = copy.deepcopy(owner.binding)
        owner.operation_store.write({"operations": {owner.label: owner.operation}})
        owner.join()
        owner.rows("kubernetes").row(
            "kubernetes",
            "kubernetes",
            owner.boot,
            "pod_created",
            {"pod_uid": "engine-uid0", "slot": 0, "node_pseudonym": "node0"},
        )
        return owner

    def checkpoint(self):
        return [
            {"stream": list(k), "next": v} for k, v in self.campaign.normalized_sequence.items()
        ]

    def wait(self, seconds):
        self.now += max(1, round(seconds * 1000))

    def open(self):
        return ClusterRuntime(
            api=self.api,
            journal=self.journal,
            binding=self.binding,
            pins=self.pins,
            config=self.config,
            clock=lambda: self.now,
            inputs=self.inputs,
            wait=self.wait,
        )

    def call(self, port):
        self.factory.config["cluster_runtime"] = self.runtime
        fn = EKSCommandFactory.dependency(self.factory, port)
        if port == "4d_cluster_authority":
            return fn(1000000, self.context)
        if port == "4d_startup_observation":
            self.objects[pod_path("unit", "engine-0")]["status"]["containerStatuses"] = [
                {
                    "name": "vllm",
                    "state": {"running": {}},
                    "restartCount": 0,
                    "containerID": "containerd://unit",
                    "imageID": "image@sha256:" + "a" * 64,
                }
            ]
            return fn("cold", self.cold, 1000000)
        if port == "campaign_capture_runtime":
            return fn(
                "attempt",
                1000000,
                self.context,
                reset=None,
                sequence_checkpoint=self.sealed_checkpoint,
            )
        if port == "4d_campaign_actions":
            self.call("campaign_capture_runtime")
            return fn("attempt", self.campaign, 1000000, self.context, Mock(), reset=None)
        return fn(1000000)

    def subject(self, port):
        if port == "4d_cluster_authority":
            return self.context
        if port == "4d_startup_observation":
            return {"name": "cold", "receipt": self.cold}
        if port == "campaign_capture_runtime":
            return {
                "operation": "attempt",
                "context": self.context,
                "reset": None,
                "checkpoint": self.sealed_checkpoint,
            }
        if port == "4d_campaign_actions":
            return {"operation": "attempt", "context": self.context, "reset": None}
        return None

    def bad(self, port):
        if port == "4d_cluster_authority":
            self.objects[self.config["cluster_path"]]["metadata"]["uid"] = "other"
        elif port == "4d_setup_lifecycle":
            self.inputs["setup"]["pins"] = {}
        elif port == "4d_device_release_observer":
            path = self.inputs["device"]["0"]["report_path"]
            report = strict_json(self.objects[path]["data"]["receipt.json"])
            report["node_uid"] = "other"
            self.objects[path]["data"]["receipt.json"] = encode(report).decode()
        elif port == "4d_startup_observation":
            self.cold["node_uid"] = "other"
        elif port == "4d_campaign_actions":
            self.inputs["campaign_actions"]["attempt:1"]["target_slot"] = 1
        elif port == "part2_setup_runtime":
            self.inputs["setup_runtime"]["row5"]["owner"] = self.campaign
        elif port == "campaign_capture_runtime":
            self.inputs["campaign_runtime"]["attempt:1"]["root"] = "different"
