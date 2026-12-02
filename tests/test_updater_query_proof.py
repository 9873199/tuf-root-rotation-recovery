# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for the proven target query interface.

These tests exercise ``Updater.get_targetinfo_with_proof`` against the
in-memory ``RepositorySimulator`` with fully signed metadata. No target file
is downloaded and no production key is used: every signer is generated
locally by the simulator.

Coverage:
  * top-level and multi-level delegation chains with independently verified
    proof contents (raw-byte SHA-256, version, genuinely verified keyids),
  * terminating delegations blocking later candidates (hit and miss),
  * diamond delegation where one role name is reached through two parents,
    including an in-memory cache hit across queries,
  * cyclic delegation graphs,
  * explicit path-hash-prefix buckets and succinct hash bins,
  * metadata served from the on-disk cache,
  * missing metadata (HTTP 404), unsigned metadata and a forged signature,
  * the ``max_delegations`` budget boundary,
  * immutability/isolation of returned objects and parity with
    ``Updater.get_targetinfo``.
"""

import dataclasses
import hashlib
import json
import os
import tempfile
import unittest
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from securesystemslib.signer import CryptoSigner

from tests.repository_simulator import RepositorySimulator
from tuf.api import exceptions
from tuf.api.metadata import (
    SPECIFICATION_VERSION,
    DelegatedRole,
    Metadata,
    MetaFile,
    TargetFile,
    Targets,
)
from tuf.ngclient import (
    QueryProof,
    QueryStatus,
    TargetQueryResult,
    Updater,
    UpdaterConfig,
)
from tuf.ngclient.fetcher import FetcherInterface

METADATA_URL = "https://example.com/metadata/"
TARGETS_URL = "https://example.com/targets/"
SPEC_VERSION = ".".join(SPECIFICATION_VERSION)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_path_with_hash_prefix(prefix: str) -> str:
    """Return a target path whose SHA-256 hex digest starts with ``prefix``."""
    for index in range(100000):
        candidate = f"bucket/target-{index}.bin"
        if sha256_bytes(candidate.encode("utf-8")).startswith(prefix):
            return candidate
    raise AssertionError(f"no path found for hash prefix {prefix!r}")


def add_delegation(
    sim: RepositorySimulator,
    delegator: str,
    role_name: str,
    *,
    paths: Optional[Sequence[str]] = ("*",),
    hash_prefixes: Optional[List[str]] = None,
    terminating: bool = False,
    threshold: int = 1,
    targets: Optional[Targets] = None,
) -> Tuple[DelegatedRole, Targets]:
    """Add a signed delegation to the simulator.

    Reusing an existing role name (diamond) reuses its targets metadata but
    creates a fresh delegation edge and signing key for the parent.
    """
    if targets is None:
        if role_name in sim.md_delegates:
            targets = sim.md_delegates[role_name].signed
        else:
            targets = Targets(1, SPEC_VERSION, sim.safe_expiry, {}, None)

    role = DelegatedRole(
        role_name,
        [],
        threshold,
        terminating,
        list(paths) if paths is not None else None,
        hash_prefixes,
    )
    sim.add_delegation(delegator, role, targets)
    return role, targets


def publish(sim: RepositorySimulator, bump_targets: bool = True) -> None:
    """Bump top-level targets version and regenerate snapshot/timestamp."""
    if bump_targets:
        sim.targets.version += 1
    sim.update_snapshot()


class TamperingFetcher(FetcherInterface):
    """Wrap a ``RepositorySimulator`` and corrupt one signature per role.

    All metadata bytes are produced by the simulator (and thus signed with
    local test keys); only the signature value of the configured roles is
    replaced with an invalid hex string while its claimed keyid is kept.
    """

    def __init__(
        self, sim: RepositorySimulator, tamper_roles: Set[str]
    ) -> None:
        self._sim = sim
        self._tamper_roles = tamper_roles

    def _fetch(self, url: str) -> Iterator[bytes]:
        data = b"".join(self._sim._fetch(url))
        path = urlparse(url).path
        for role in self._tamper_roles:
            if path.endswith((f".{role}.json", f"/{role}.json")):
                metadata = json.loads(data.decode("utf-8"))
                metadata["signatures"][0]["sig"] = "00" * 64
                data = json.dumps(metadata).encode("utf-8")
                break
        yield data


class QueryProofTestBase(unittest.TestCase):
    """Shared temp directories and Updater construction."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self._dir_counter = 0

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def workdirs(self, label: str) -> Tuple[str, str]:
        self._dir_counter += 1
        base = os.path.join(self.temp_dir.name, f"{self._dir_counter}-{label}")
        metadata_dir = os.path.join(base, "metadata")
        targets_dir = os.path.join(base, "targets")
        os.makedirs(metadata_dir)
        os.makedirs(targets_dir)
        return metadata_dir, targets_dir

    def write_root(self, metadata_dir: str, sim: RepositorySimulator) -> None:
        with open(os.path.join(metadata_dir, "root.json"), "wb") as handle:
            handle.write(sim.signed_roots[0])

    def make_updater(
        self,
        metadata_dir: str,
        targets_dir: str,
        sim: RepositorySimulator,
        *,
        max_delegations: Optional[int] = None,
        fetcher: Optional[FetcherInterface] = None,
    ) -> Updater:
        config = UpdaterConfig()
        if max_delegations is not None:
            config.max_delegations = max_delegations
        return Updater(
            metadata_dir,
            METADATA_URL,
            targets_dir,
            TARGETS_URL,
            fetcher if fetcher is not None else sim,
            config,
        )

    def make_pair(
        self,
        sim: RepositorySimulator,
        *,
        max_delegations: Optional[int] = None,
        proof_fetcher: Optional[FetcherInterface] = None,
    ) -> Tuple[Updater, Updater, str, str]:
        """Create refreshed legacy and proof updaters with separate dirs."""
        old_meta, old_targets = self.workdirs("old")
        proof_meta, proof_targets = self.workdirs("proof")
        self.write_root(old_meta, sim)
        self.write_root(proof_meta, sim)
        old_updater = self.make_updater(
            old_meta, old_targets, sim, max_delegations=max_delegations
        )
        proof_updater = self.make_updater(
            proof_meta,
            proof_targets,
            sim,
            max_delegations=max_delegations,
            fetcher=proof_fetcher,
        )
        old_updater.refresh()
        proof_updater.refresh()
        sim.fetch_tracker.metadata.clear()
        return old_updater, proof_updater, old_meta, proof_meta

    def assert_proof_authentic(
        self, proof: QueryProof, metadata_dir: str
    ) -> None:
        """Independently recompute hashes and verify every chain level.

        Uses the metadata files persisted by the Updater and the public
        verification API: keyids reported in the proof must exactly match
        the keys that cryptographically verified the original payload.
        """
        self.assertIsInstance(proof, QueryProof)
        self.assertGreaterEqual(len(proof.chain), 1)
        for role_proof in proof.chain:
            role_filename = f"{role_proof.role}.json"
            role_path = os.path.join(metadata_dir, role_filename)
            self.assertTrue(
                os.path.exists(role_path),
                f"missing persisted metadata for {role_proof.role}",
            )
            with open(role_path, "rb") as handle:
                raw_role = handle.read()
            self.assertEqual(role_proof.metadata_sha256, sha256_bytes(raw_role))
            self.assertEqual(role_proof.metadata_sha256, sha256_file(role_path))

            role_metadata = Metadata.from_bytes(raw_role)
            delegator_path = os.path.join(
                metadata_dir, f"{role_proof.delegator}.json"
            )
            self.assertTrue(os.path.exists(delegator_path))
            with open(delegator_path, "rb") as handle:
                delegator_raw = handle.read()
            delegator_metadata = Metadata.from_bytes(delegator_raw)
            delegator = delegator_metadata.signed
            role_definition = delegator.get_delegated_role(role_proof.role)

            result = delegator.get_verification_result(
                role_proof.role,
                role_metadata.signed_bytes,
                role_metadata.signatures,
            )
            self.assertTrue(
                result.verified,
                f"{role_proof.role} proof keyids do not verify",
            )
            self.assertEqual(role_proof.threshold, role_definition.threshold)
            self.assertEqual(
                role_proof.authorized_keyids,
                tuple(role_definition.keyids),
            )
            expected_verified = tuple(
                keyid
                for keyid in role_definition.keyids
                if keyid in result.signed
            )
            self.assertEqual(role_proof.verified_keyids, expected_verified)
            self.assertGreaterEqual(
                len(role_proof.verified_keyids), role_proof.threshold
            )


class TestQueryProofSuccess(QueryProofTestBase):
    """Successful queries and proof contents."""

    def _top_level_fixture(
        self,
    ) -> Tuple[
        RepositorySimulator,
        bytes,
        str,
        TargetFile,
        Updater,
        str,
        TargetQueryResult,
    ]:
        sim = RepositorySimulator()
        content = b"top-level target contents"
        target_path = "top/root-file.txt"
        sim.add_target(Targets.type, content, target_path)
        sim.targets.version = 3
        publish(sim, bump_targets=False)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)
        legacy_target = old_updater.get_targetinfo(target_path)
        result = proof_updater.get_targetinfo_with_proof(target_path)
        assert legacy_target is not None
        assert result.status is QueryStatus.FOUND
        assert result.target is not None
        assert result.proof is not None
        return (
            sim,
            content,
            target_path,
            legacy_target,
            proof_updater,
            proof_meta,
            result,
        )

    def test_top_level_target_proof_contents(self) -> None:
        (
            sim,
            content,
            target_path,
            legacy_target,
            _proof_updater,
            proof_meta,
            result,
        ) = self._top_level_fixture()
        proof = result.proof
        target = result.target
        assert proof is not None and target is not None

        self.assertIsInstance(result, TargetQueryResult)
        self.assertEqual(result.status, QueryStatus.FOUND)
        self.assertTrue(result.is_found)
        self.assertTrue(result.complete)

        # Target information matches the legacy query and the repository.
        self.assertEqual(target.to_dict(), legacy_target.to_dict())
        repo_target = sim.targets.targets[target_path]
        self.assertEqual(target.to_dict(), repo_target.to_dict())
        self.assertEqual(target.length, len(content))
        self.assertEqual(target.hashes["sha256"], sha256_bytes(content))

        # Proof shape and target digest.
        self.assertEqual(proof.target_path, target_path)
        self.assertEqual(proof.target_length, len(content))
        self.assertEqual(proof.target_hashes["sha256"], sha256_bytes(content))
        self.assertEqual(proof.roles, ("targets",))
        role_proof = proof.chain[0]
        self.assertEqual(role_proof.role, Targets.type)
        self.assertEqual(role_proof.delegator, "root")
        self.assertEqual(role_proof.version, 3)
        self.assertEqual(
            role_proof.authorized_keyids,
            tuple(sim.root.roles["targets"].keyids),
        )
        self.assertEqual(
            role_proof.verified_keyids,
            tuple(sim.root.roles["targets"].keyids),
        )
        self.assert_proof_authentic(proof, proof_meta)

    def test_top_level_proof_immutable_and_target_isolated(self) -> None:
        (
            _sim,
            content,
            target_path,
            _legacy,
            proof_updater,
            _proof_meta,
            result,
        ) = self._top_level_fixture()
        proof = result.proof
        target = result.target
        assert proof is not None and target is not None

        # The proof is a plain immutable value object.
        with self.assertRaises(dataclasses.FrozenInstanceError):
            proof.chain = ()  # type: ignore[misc]
        with self.assertRaises(TypeError):
            proof.target_hashes["sha256"] = "mutated"  # type: ignore[index]
        serialized = json.dumps(proof.to_dict())
        self.assertIn("metadata_sha256", serialized)

        # Mutating the returned target copy must not pollute later queries.
        target.length = 123456
        target.hashes["sha256"] = "mutated"
        again = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(again.status, QueryStatus.FOUND)
        assert again.target is not None
        self.assertEqual(again.target.length, len(content))
        self.assertEqual(again.target.hashes["sha256"], sha256_bytes(content))
        legacy_again = proof_updater.get_targetinfo(target_path)
        assert legacy_again is not None
        self.assertEqual(legacy_again.length, len(content))

    def test_basic_delegation_chain(self) -> None:
        sim = RepositorySimulator()
        content = b"# README\n"
        target_path = "README.md"
        add_delegation(sim, "targets", "A", paths=["*.md"])
        sim.add_target("A", content, target_path)
        publish(sim)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)

        legacy_target = old_updater.get_targetinfo(target_path)
        result = proof_updater.get_targetinfo_with_proof(target_path)

        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        assert legacy_target is not None
        assert result.target is not None
        self.assertEqual(legacy_target.to_dict(), result.target.to_dict())
        self.assertEqual(proof.roles, ("targets", "A"))
        targets_proof, a_proof = proof.chain
        self.assertEqual(targets_proof.version, sim.targets.version)
        self.assertEqual(a_proof.delegator, "targets")
        self.assertEqual(a_proof.version, 1)
        self.assertEqual(
            a_proof.metadata_sha256,
            sha256_file(os.path.join(proof_meta, "A.json")),
        )
        target_delegations = sim.targets.delegations
        assert target_delegations is not None
        assert target_delegations.roles is not None
        expected_keyid = target_delegations.roles["A"].keyids[0]
        self.assertEqual(a_proof.authorized_keyids, (expected_keyid,))
        self.assertEqual(a_proof.verified_keyids, (expected_keyid,))
        self.assertEqual(proof.target_hashes["sha256"], sha256_bytes(content))
        self.assert_proof_authentic(proof, proof_meta)

        # A path not matching the delegation pattern is a complete miss.
        missing = proof_updater.get_targetinfo_with_proof("notes.txt")
        self.assertEqual(missing.status, QueryStatus.NOT_FOUND)
        self.assertTrue(missing.complete)
        self.assertIsNone(missing.proof)
        self.assertIsNone(old_updater.get_targetinfo("notes.txt"))

    def test_proof_after_legacy_query_on_same_updater(self) -> None:
        # The headline workflow: get_targetinfo() already reported the
        # target; the proof query on the same Updater must still recover the
        # real authorization chain from the cached trusted metadata.
        sim = RepositorySimulator()
        content = b"already known target"
        target_path = "known/app.txt"
        add_delegation(sim, "targets", "A", paths=["known/*"])
        add_delegation(sim, "A", "B", paths=["known/*"])
        sim.add_target("B", content, target_path)
        publish(sim)

        meta_dir, targets_dir = self.workdirs("legacy-first")
        self.write_root(meta_dir, sim)
        updater = self.make_updater(meta_dir, targets_dir, sim)
        updater.refresh()

        legacy = updater.get_targetinfo(target_path)
        assert legacy is not None
        self.assertEqual(legacy.hashes["sha256"], sha256_bytes(content))

        result = updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        self.assertEqual(proof.roles, ("targets", "A", "B"))
        self.assertEqual(proof.target_hashes["sha256"], sha256_bytes(content))
        self.assert_proof_authentic(proof, meta_dir)
        a_delegations = sim.md_delegates["A"].signed.delegations
        assert a_delegations is not None and a_delegations.roles is not None
        self.assertEqual(
            proof.chain[-1].verified_keyids,
            (a_delegations.roles["B"].keyids[0],),
        )
        assert result.target is not None
        self.assertEqual(result.target.to_dict(), legacy.to_dict())

    def test_threshold_two_reports_all_verified_keyids(self) -> None:
        sim = RepositorySimulator()
        content = b"multi-signature role target"
        target_path = "multi/data.bin"
        role, _targets = add_delegation(
            sim, "targets", "multi", paths=["multi/*"], threshold=2
        )
        # Add a second authorized key/signer so the threshold of 2 is met
        # by two genuinely valid signatures.
        second_signer = CryptoSigner.generate_ed25519()
        sim.targets.add_key(second_signer.public_key, "multi")
        sim.add_signer("multi", second_signer)
        sim.add_target("multi", content, target_path)
        publish(sim)

        self.assertEqual(role.threshold, 2)
        self.assertEqual(len(role.keyids), 2)
        self.assertEqual(len(sim.signers["multi"]), 2)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)

        legacy = old_updater.get_targetinfo(target_path)
        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        assert legacy is not None and result.target is not None
        self.assertEqual(legacy.to_dict(), result.target.to_dict())
        proof = result.proof
        assert proof is not None
        self.assertEqual(proof.roles, ("targets", "multi"))
        multi_proof = proof.chain[-1]
        self.assertEqual(multi_proof.threshold, 2)
        self.assertEqual(len(multi_proof.verified_keyids), 2)
        self.assertEqual(set(multi_proof.verified_keyids), set(role.keyids))
        self.assertEqual(multi_proof.verified_keyids, tuple(role.keyids))
        self.assert_proof_authentic(proof, proof_meta)

    def test_terminating_delegation_blocks_later_candidate_hit(self) -> None:
        sim = RepositorySimulator()
        shared_path = "shared.txt"
        content_a = b"content served by terminating A"
        content_b = b"content served by non-terminating B"
        add_delegation(sim, "targets", "A", paths=["*"], terminating=True)
        add_delegation(sim, "targets", "B", paths=["*"])
        sim.add_target("A", content_a, shared_path)
        sim.add_target("B", content_b, shared_path)
        publish(sim)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(shared_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        # The terminating role A is the adopted leaf; B is never reached.
        self.assertEqual(proof.roles, ("targets", "A"))
        self.assertEqual(proof.target_hashes["sha256"], sha256_bytes(content_a))
        self.assertNotEqual(
            proof.target_hashes["sha256"], sha256_bytes(content_b)
        )
        self.assert_proof_authentic(proof, proof_meta)

        fetched_roles = [role for role, _ in sim.fetch_tracker.metadata]
        self.assertIn("A", fetched_roles)
        self.assertNotIn("B", fetched_roles)

        legacy_target = old_updater.get_targetinfo(shared_path)
        assert legacy_target is not None
        assert result.target is not None
        self.assertEqual(
            legacy_target.hashes["sha256"], sha256_bytes(content_a)
        )
        self.assertEqual(result.target.to_dict(), legacy_target.to_dict())

    def test_terminating_delegation_blocks_later_candidate_miss(self) -> None:
        sim = RepositorySimulator()
        blocked_path = "blocked.txt"
        content_b = b"only B has this"
        add_delegation(sim, "targets", "A", paths=["*"], terminating=True)
        add_delegation(sim, "targets", "B", paths=["*"])
        sim.add_target("B", content_b, blocked_path)
        publish(sim)

        old_updater, proof_updater, _, _ = self.make_pair(sim)
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(blocked_path)
        # Terminating A claims the path and lacks the target: the search is
        # complete per TUF rules and B must not be backtracked to.
        self.assertEqual(result.status, QueryStatus.NOT_FOUND)
        self.assertTrue(result.complete)
        self.assertIsNone(result.proof)
        self.assertIsNone(old_updater.get_targetinfo(blocked_path))

        fetched_roles = [role for role, _ in sim.fetch_tracker.metadata]
        self.assertIn("A", fetched_roles)
        self.assertNotIn("B", fetched_roles)

    def _build_diamond_repo(self) -> Tuple[RepositorySimulator, str, str]:
        """Build targets->{A,B}->C diamond with per-parent C keyids."""
        sim = RepositorySimulator()
        spec_version = ".".join(SPECIFICATION_VERSION)

        add_delegation(sim, "targets", "A", paths=["*"])
        add_delegation(sim, "targets", "B", paths=["*"])

        # One shared C metadata role, delegated by both A and B but with
        # distinct edge keyids and distinct path scopes.
        c_targets = Targets(1, spec_version, sim.safe_expiry, {}, None)
        add_delegation(sim, "A", "C", paths=["a-only.txt"], targets=c_targets)
        add_delegation(sim, "B", "C", paths=["*"], targets=c_targets)
        sim.add_target("C", b"content for a path", "a-only.txt")
        sim.add_target("C", b"content for b path, longer", "b-only.txt")
        publish(sim)

        a_delegations = sim.md_delegates["A"].signed.delegations
        b_delegations = sim.md_delegates["B"].signed.delegations
        assert a_delegations is not None and a_delegations.roles is not None
        assert b_delegations is not None and b_delegations.roles is not None
        kid_a_c = a_delegations.roles["C"].keyids[0]
        kid_b_c = b_delegations.roles["C"].keyids[0]
        return sim, kid_a_c, kid_b_c

    def test_diamond_same_role_different_parent_with_cache(self) -> None:
        sim, kid_a_c, kid_b_c = self._build_diamond_repo()
        self.assertNotEqual(kid_a_c, kid_b_c)
        # The shared C metadata is signed by both edge keys on fetch.
        self.assertEqual(set(sim.signers["C"].keys()), {kid_a_c, kid_b_c})

        meta_dir, targets_dir = self.workdirs("diamond-proof")
        self.write_root(meta_dir, sim)
        updater = self.make_updater(meta_dir, targets_dir, sim)
        updater.refresh()

        first = updater.get_targetinfo_with_proof("a-only.txt")
        self.assertEqual(first.status, QueryStatus.FOUND, first.error)
        proof_a = first.proof
        assert proof_a is not None
        self.assertEqual(proof_a.roles, ("targets", "A", "C"))
        c_proof_a = proof_a.chain[-1]
        self.assertEqual(c_proof_a.delegator, "A")
        self.assertEqual(c_proof_a.verified_keyids, (kid_a_c,))
        self.assertNotIn(kid_b_c, c_proof_a.verified_keyids)
        self.assert_proof_authentic(proof_a, meta_dir)

        c_path = os.path.join(meta_dir, "C.json")
        with open(c_path, "rb") as handle:
            c_bytes_on_disk = handle.read()
        self.assertEqual(len(json.loads(c_bytes_on_disk)["signatures"]), 2)
        self.assertEqual(
            c_proof_a.metadata_sha256, sha256_bytes(c_bytes_on_disk)
        )

        # Second query reaches the same cached role C through parent B.
        second = updater.get_targetinfo_with_proof("b-only.txt")
        self.assertEqual(second.status, QueryStatus.FOUND, second.error)
        proof_b = second.proof
        assert proof_b is not None
        self.assertEqual(proof_b.roles, ("targets", "B", "C"))
        c_proof_b = proof_b.chain[-1]
        self.assertEqual(c_proof_b.delegator, "B")
        self.assertEqual(c_proof_b.verified_keyids, (kid_b_c,))
        self.assertNotIn(kid_a_c, c_proof_b.verified_keyids)
        # Same original C bytes, but the parent-specific verified keyid.
        self.assertEqual(c_proof_b.metadata_sha256, c_proof_a.metadata_sha256)
        self.assert_proof_authentic(proof_b, meta_dir)

        # The two proofs never splice evidence from the other chain.
        self.assertNotEqual(
            proof_a.chain[-1].verified_keyids,
            proof_b.chain[-1].verified_keyids,
        )
        self.assertEqual(
            proof_b.target_hashes["sha256"],
            sha256_bytes(b"content for b path, longer"),
        )

        # A legacy updater reproduces both results on the same graph.
        old_meta, old_targets = self.workdirs("diamond-old")
        self.write_root(old_meta, sim)
        old_updater = self.make_updater(old_meta, old_targets, sim)
        old_updater.refresh()
        legacy_a = old_updater.get_targetinfo("a-only.txt")
        legacy_b = old_updater.get_targetinfo("b-only.txt")
        assert legacy_a is not None and legacy_b is not None
        assert first.target is not None and second.target is not None
        self.assertEqual(legacy_a.to_dict(), first.target.to_dict())
        self.assertEqual(legacy_b.to_dict(), second.target.to_dict())

        # Mutating one result cannot change the other proof or Updater state.
        second.target.length = 0
        retry = updater.get_targetinfo_with_proof("b-only.txt")
        self.assertEqual(retry.status, QueryStatus.FOUND)
        assert retry.proof is not None
        self.assertEqual(retry.proof.chain[-1].verified_keyids, (kid_b_c,))

    def test_cyclic_delegation_graph(self) -> None:
        sim = RepositorySimulator()
        target_path = "cycle-target.txt"
        content = b"reachable through the cycle graph"
        add_delegation(sim, "targets", "A", paths=["*"])
        add_delegation(sim, "targets", "B", paths=["*"])
        add_delegation(sim, "B", "C", paths=["*"])
        add_delegation(sim, "C", "D", paths=["*"])
        # D delegates back to B: the visited-role set must break the cycle.
        add_delegation(sim, "D", "B", paths=["*"])
        sim.add_target("D", content, target_path)
        publish(sim)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        self.assertEqual(proof.roles, ("targets", "B", "C", "D"))
        self.assert_proof_authentic(proof, proof_meta)
        self.assertEqual(
            [role for role, _ in sim.fetch_tracker.metadata],
            ["A", "B", "C", "D"],
        )

        legacy_target = old_updater.get_targetinfo(target_path)
        assert legacy_target is not None
        assert result.target is not None
        self.assertEqual(legacy_target.to_dict(), result.target.to_dict())

        # A missing target forces a full traversal; the cycle edge to the
        # already-visited B is skipped and the search completes.
        missing = proof_updater.get_targetinfo_with_proof("missing-cycle-path")
        self.assertEqual(missing.status, QueryStatus.NOT_FOUND)
        self.assertTrue(missing.complete)
        self.assertIsNone(missing.proof)
        self.assertIsNone(old_updater.get_targetinfo("missing-cycle-path"))

    def test_path_hash_prefix_buckets(self) -> None:
        sim = RepositorySimulator()
        add_delegation(
            sim,
            "targets",
            "role1",
            paths=None,
            hash_prefixes=["8", "9", "a", "b"],
        )
        add_delegation(
            sim,
            "targets",
            "role2",
            paths=None,
            hash_prefixes=["0", "1", "2", "3"],
        )
        add_delegation(
            sim,
            "targets",
            "role3",
            paths=None,
            hash_prefixes=["c", "d", "e", "f"],
        )
        cases = [
            ("a", "role1", b"bucket-one"),
            ("2", "role2", b"bucket-two"),
            ("f", "role3", b"bucket-three"),
        ]
        paths: Dict[str, str] = {}
        for prefix, role, content in cases:
            path = find_path_with_hash_prefix(prefix)
            paths[role] = path
            sim.add_target(role, content, path)
        publish(sim)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)

        target_delegations = sim.targets.delegations
        assert target_delegations is not None
        assert target_delegations.roles is not None
        for _prefix, role, content in cases:
            target_path = paths[role]
            legacy = old_updater.get_targetinfo(target_path)
            result = proof_updater.get_targetinfo_with_proof(target_path)
            self.assertEqual(result.status, QueryStatus.FOUND, result.error)
            proof = result.proof
            assert proof is not None
            assert legacy is not None and result.target is not None
            self.assertEqual(legacy.to_dict(), result.target.to_dict())
            self.assertEqual(proof.roles, ("targets", role))
            role_proof = proof.chain[-1]
            self.assertEqual(
                role_proof.verified_keyids,
                (target_delegations.roles[role].keyids[0],),
            )
            self.assertEqual(
                role_proof.metadata_sha256,
                sha256_file(os.path.join(proof_meta, f"{role}.json")),
            )
            self.assertEqual(
                proof.target_hashes["sha256"], sha256_bytes(content)
            )
            self.assert_proof_authentic(proof, proof_meta)

    def test_hash_prefix_without_matching_bucket_is_complete_miss(self) -> None:
        sim = RepositorySimulator()
        add_delegation(
            sim,
            "targets",
            "role1",
            paths=None,
            hash_prefixes=["8", "9", "a", "b"],
        )
        publish(sim)
        uncovered = find_path_with_hash_prefix("5")

        old_updater, proof_updater, _, _ = self.make_pair(sim)
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(uncovered)
        self.assertEqual(result.status, QueryStatus.NOT_FOUND)
        self.assertTrue(result.complete)
        self.assertIsNone(result.proof)
        self.assertIsNone(old_updater.get_targetinfo(uncovered))
        # No hash bucket role is applicable for this prefix.
        self.assertEqual(sim.fetch_tracker.metadata, [])

    def test_succinct_hash_bin_proof(self) -> None:
        sim = RepositorySimulator()
        sim.add_succinct_roles("targets", bit_length=2, name_prefix="bin")
        target_path = "foo"  # sha256("foo") maps to bin-0 with 2 bits
        content = b"succinct bin target"
        sim.add_target("bin-0", content, target_path)
        publish(sim)

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)

        legacy = old_updater.get_targetinfo(target_path)
        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        assert legacy is not None and result.target is not None
        self.assertEqual(legacy.to_dict(), result.target.to_dict())
        self.assertEqual(proof.roles, ("targets", "bin-0"))
        bin_proof = proof.chain[-1]
        self.assertEqual(bin_proof.delegator, "targets")
        target_delegations = sim.targets.delegations
        assert target_delegations is not None
        succinct = target_delegations.succinct_roles
        assert succinct is not None
        self.assertEqual(bin_proof.threshold, succinct.threshold)
        self.assertEqual(bin_proof.verified_keyids, tuple(succinct.keyids))
        self.assert_proof_authentic(proof, proof_meta)

    def test_proof_from_on_disk_cache(self) -> None:
        sim = RepositorySimulator()
        content = b"cached metadata chain target"
        target_path = "cached/file.txt"
        add_delegation(sim, "targets", "A", paths=["cached/*"])
        sim.add_target("A", content, target_path)
        publish(sim)

        meta_dir, targets_dir = self.workdirs("disk-cache")
        self.write_root(meta_dir, sim)
        first = self.make_updater(meta_dir, targets_dir, sim)
        first.refresh()
        first_result = first.get_targetinfo_with_proof(target_path)
        self.assertEqual(
            first_result.status, QueryStatus.FOUND, first_result.error
        )

        # A brand-new Updater reuses the metadata files persisted on disk.
        second_targets_dir = os.path.join(self.temp_dir.name, "second-targets")
        os.makedirs(second_targets_dir)
        second = self.make_updater(meta_dir, second_targets_dir, sim)
        result = second.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        proof = result.proof
        assert proof is not None
        self.assertEqual(proof.roles, ("targets", "A"))
        self.assert_proof_authentic(proof, meta_dir)
        self.assertEqual(
            proof.chain[-1].metadata_sha256,
            sha256_file(os.path.join(meta_dir, "A.json")),
        )
        self.assertEqual(proof.target_hashes["sha256"], sha256_bytes(content))

        # Legacy query on the same warm cache returns the same target.
        legacy = second.get_targetinfo(target_path)
        assert legacy is not None and result.target is not None
        self.assertEqual(legacy.to_dict(), result.target.to_dict())


class TestQueryProofFailures(QueryProofTestBase):
    """Distinct failure outcomes and no half-built proof."""

    def test_missing_metadata_role_is_fetch_failure(self) -> None:
        sim = RepositorySimulator()
        add_delegation(sim, "targets", "ok", paths=["*"])
        # A delegation edge whose metadata is neither published nor in
        # snapshot... actually add the snapshot meta so the client attempts
        # the download and the simulator answers 404.
        ghost = DelegatedRole("ghost", [], 1, False, ["*"])
        target_delegations = sim.targets.delegations
        assert target_delegations is not None
        assert target_delegations.roles is not None
        target_delegations.roles["ghost"] = ghost
        sim.snapshot.meta["ghost.json"] = MetaFile(version=1)
        publish(sim)

        old_updater, proof_updater, _, _ = self.make_pair(sim)

        result = proof_updater.get_targetinfo_with_proof("anything.bin")
        self.assertEqual(
            result.status, QueryStatus.METADATA_FETCH_FAILED, result.error
        )
        self.assertEqual(result.error_type, "DownloadHTTPError")
        self.assertIsNone(result.proof)
        self.assertIsNone(result.target)
        self.assertFalse(result.complete)

        with self.assertRaises(exceptions.DownloadHTTPError) as context:
            old_updater.get_targetinfo("anything.bin")
        self.assertEqual(context.exception.status_code, 404)

    def test_unsigned_role_is_signature_failure_and_recovers(self) -> None:
        sim = RepositorySimulator()
        target_path = "signed-by-nobody.txt"
        add_delegation(sim, "targets", "bad", paths=["*"])
        sim.add_target("bad", b"content", target_path)
        publish(sim)

        bad_signer = next(iter(sim.signers["bad"].values()))
        sim.signers["bad"].clear()

        old_updater, proof_updater, _, proof_meta = self.make_pair(sim)

        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(
            result.status, QueryStatus.INVALID_SIGNATURE, result.error
        )
        self.assertEqual(result.error_type, "UnsignedMetadataError")
        self.assertIsNone(result.proof)
        self.assertIsNone(result.target)
        self.assertFalse(result.complete)
        # Failed metadata must not be persisted as a "successful" cache file.
        self.assertFalse(os.path.exists(os.path.join(proof_meta, "bad.json")))

        with self.assertRaises(exceptions.UnsignedMetadataError):
            old_updater.get_targetinfo(target_path)

        # Restore the signer and retry: the Updater state was not corrupted
        # by the failed attempt and no partial proof was retained.
        sim.add_signer("bad", bad_signer)
        retry = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(retry.status, QueryStatus.FOUND, retry.error)
        assert retry.proof is not None
        self.assertEqual(retry.proof.roles, ("targets", "bad"))
        self.assert_proof_authentic(retry.proof, proof_meta)

    def test_forged_signature_with_claimed_keyid_rejected(self) -> None:
        sim = RepositorySimulator()
        target_path = "forged.txt"
        add_delegation(sim, "targets", "forged", paths=["*"])
        sim.add_target("forged", b"forged metadata target", target_path)
        publish(sim)

        tamper = TamperingFetcher(sim, {"forged"})
        proof_meta, proof_targets = self.workdirs("forged-proof")
        old_meta, old_targets = self.workdirs("forged-old")
        self.write_root(proof_meta, sim)
        self.write_root(old_meta, sim)
        proof_updater = self.make_updater(
            proof_meta, proof_targets, sim, fetcher=tamper
        )
        old_updater = self.make_updater(
            old_meta, old_targets, sim, fetcher=tamper
        )
        proof_updater.refresh()
        old_updater.refresh()

        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(
            result.status, QueryStatus.INVALID_SIGNATURE, result.error
        )
        self.assertEqual(result.error_type, "UnsignedMetadataError")
        self.assertIsNone(result.proof)

        with self.assertRaises(exceptions.UnsignedMetadataError):
            old_updater.get_targetinfo(target_path)


class TestQueryProofBudget(QueryProofTestBase):
    """max_delegations boundary behavior."""

    def _chain_repo(self) -> RepositorySimulator:
        sim = RepositorySimulator()
        previous = "targets"
        for index in range(1, 5):
            role_name = f"L{index}"
            add_delegation(sim, previous, role_name, paths=["deep/*"])
            previous = role_name
        sim.add_target("L4", b"budget boundary data", "deep/budget.txt")
        publish(sim)
        return sim

    def test_budget_boundary_found_at_last_allowed_delegation(self) -> None:
        sim = self._chain_repo()
        target_path = "deep/budget.txt"

        old_meta, old_targets = self.workdirs("budget-old-4")
        proof_meta, proof_targets = self.workdirs("budget-proof-4")
        self.write_root(old_meta, sim)
        self.write_root(proof_meta, sim)
        old_updater = self.make_updater(
            old_meta, old_targets, sim, max_delegations=4
        )
        proof_updater = self.make_updater(
            proof_meta, proof_targets, sim, max_delegations=4
        )
        old_updater.refresh()
        proof_updater.refresh()
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(result.status, QueryStatus.FOUND, result.error)
        assert result.proof is not None
        self.assertEqual(
            result.proof.roles, ("targets", "L1", "L2", "L3", "L4")
        )
        self.assert_proof_authentic(result.proof, proof_meta)
        self.assertEqual(
            [role for role, _ in sim.fetch_tracker.metadata],
            ["L1", "L2", "L3", "L4"],
        )

        legacy = old_updater.get_targetinfo(target_path)
        assert legacy is not None and result.target is not None
        self.assertEqual(legacy.to_dict(), result.target.to_dict())

    def test_budget_exhausted_before_final_role(self) -> None:
        sim = self._chain_repo()
        target_path = "deep/budget.txt"

        old_meta, old_targets = self.workdirs("budget-old-3")
        proof_meta, proof_targets = self.workdirs("budget-proof-3")
        self.write_root(old_meta, sim)
        self.write_root(proof_meta, sim)
        old_updater = self.make_updater(
            old_meta, old_targets, sim, max_delegations=3
        )
        proof_updater = self.make_updater(
            proof_meta, proof_targets, sim, max_delegations=3
        )
        old_updater.refresh()
        proof_updater.refresh()
        sim.fetch_tracker.metadata.clear()

        result = proof_updater.get_targetinfo_with_proof(target_path)
        self.assertEqual(
            result.status, QueryStatus.BUDGET_EXHAUSTED, result.error
        )
        self.assertFalse(result.complete)
        self.assertIsNone(result.proof)
        self.assertIsNone(result.target)
        self.assertEqual(result.remaining_roles, 1)
        assert result.error is not None
        self.assertIn("max_delegations", result.error)
        self.assertEqual(
            [role for role, _ in sim.fetch_tracker.metadata],
            ["L1", "L2", "L3"],
        )

        # Repeating the query keeps reporting the incomplete budget state
        # rather than turning into an authoritative not-found.
        missing = proof_updater.get_targetinfo_with_proof("deep/missing.txt")
        self.assertEqual(
            missing.status, QueryStatus.BUDGET_EXHAUSTED, missing.error
        )

        # The legacy API silently reports None at the budget boundary.
        self.assertIsNone(old_updater.get_targetinfo(target_path))


if __name__ == "__main__":
    unittest.main()
