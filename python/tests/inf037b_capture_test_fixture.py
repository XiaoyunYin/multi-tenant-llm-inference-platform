"""Portable capture-owner and snapshot-store fixtures shared by CPU tests."""

import copy
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from inference_platform import inf037b_capture_inventory as inventory
from inference_platform.inf037b_archive import encode
from inference_platform.inf037b_capture import CaptureOwner
from inference_platform.inf037b_row5_kind import row5_runtime_sources

ORIGINS = (
    {"uid": "old0", "slot": 0, "node": "node0", "process_generation": "p0"},
    {"uid": "old1", "slot": 1, "node": "node1", "process_generation": "p1"},
    {"uid": "new0", "slot": 0, "node": "node0", "process_generation": "p2"},
)


class SnapshotStore:
    """Portable durable-store substitute; no directory-fsync emulation."""

    def __init__(self, path, state):
        self.path, self.state = path, copy.deepcopy(state)
        self.reads = 0
        path.mkdir()
        self.write(state)

    @contextmanager
    def lock(self):
        yield

    def read(self):
        self.reads += 1
        return copy.deepcopy(self.state)

    def write(self, state):
        self.state = copy.deepcopy(state)
        (self.path / "state.json").write_bytes(encode(state))


class CaptureFixture(unittest.TestCase):
    def worker_owner(self):
        owner, _ = self.loss_owner()
        owner.binding.update(session_id="s", pins={})
        owner.boot, owner.boot_path = "boot", owner.root / "boot"
        owner.boot_path.write_text("boot")
        owner.attempt, owner.stages = 1, [1]
        owner.builders, owner.clock_rows = {}, []
        owner.operation = {"body": {"binding": owner.binding}}
        owner.label = "operation"
        owner.operation_store = SnapshotStore(
            owner.root / "operations", {"operations": {"operation": owner.operation}}
        )
        owner.join()
        return owner

    def loss_owner(self):
        owner, _, _ = self.owner_files()
        owner.io_lock, owner.failed = threading.RLock(), False
        owner.archive_pending, owner.archive_directories = set(), set()
        owner.client_completions, owner.fsync_count, owner.barrier_count = [], 0, 0
        owner.store = SnapshotStore(owner.root / "store", {"capture": {}})
        owner.binding["capture_budgets"] = {
            source: {"raw_bytes": 100, "index_bytes": 10000, "records": 10}
            for source in owner.sources
        }
        barriers = []

        def flush(source):
            barriers.append(source)
            for key in ("data", "index"):
                owner.wire[source][key].flush()

        owner.barrier = flush  # Portable component, not Linux fsync evidence.
        return owner, barriers

    def owner_files(self, *, open_files=True):
        """Exercise the owner's real file-creation component, not DurableStore.

        The full constructor remains Linux-only and its existing suite is not
        bypassed. These row lineages are explicit component-test bindings, not
        a claim that the missing EKS factory/normalization routing is built.
        """
        declared = inventory.source_inventory(origins=ORIGINS)
        sources = row5_runtime_sources({"gateway0": "g0", "gateway1": "g1"}, "boot")
        expected = {
            *sources,
            "kubernetes",
            "node-cache:node0",
            "node-cache:node1",
            *(
                prefix + "slot" + str(slot)
                for prefix in ("metrics:", "native:", "lifecycle:")
                for slot in (0, 1)
            ),
        }
        for name in expected - sources.keys():
            sources[name] = [["controller", "component:" + name, "boot"]]
        owner = CaptureOwner.__new__(CaptureOwner)
        owner.root = Path(self.enterContext(TemporaryDirectory(prefix="r333-wire-")))
        (owner.root / "wire").mkdir()
        owner.binding, owner.sources, owner.wire = {"capture_inventory": declared}, sources, {}
        owner.lock, owner.closed = threading.RLock(), False
        owner.operation_sha256, owner.sequence = "a" * 64, 0
        if open_files:
            owner._open_wire_sources()
            for files in owner.wire.values():
                self.addCleanup(files["data"].close)
                self.addCleanup(files["index"].close)
        return owner, declared, expected
