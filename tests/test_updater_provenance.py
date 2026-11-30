# Copyright the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Test Updater.get_targetinfo_with_proof() delegation chain proofs.

All tests run locally against RepositorySimulator: no target files are
downloaded and no production keys are used.
"""

import hashlib
import os
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from typing import List, Optional, Tuple

from securesystemslib.signer import CryptoSigner

from tests.repository_simulator import RepositorySimulator
from tuf.api.exceptions import (
    MaxDelegationsExceededError,
    UnsignedMetadataError,
)
from tuf.api.metadata import DelegatedRole, TargetFile, Targets
from tuf.ngclient import TargetQueryProof, Updater
from tuf.ngclient.config import UpdaterConfig


class TestTargetProvenance(unittest.TestCase):
    """Test target query proofs over various delegation graphs."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.metadata_dir = os.path.join(self.temp_dir.name, "metadata")
        self.targets_dir = os.path.join(self.temp_dir.name, "targets")
        os.mkdir(self.metadata_dir)
        os.mkdir(self.targets_dir)
        self.sim = RepositorySimulator()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _add_delegation(
        self,
        delegator: str,
        name: str,
        paths: Optional[List[str]] = None,
        terminating: bool = False,
    ) -> None:
        role = DelegatedRole(name, [], 1, terminating, paths or ["*"], None)
        targets = Targets(1, "1.0.31", self.sim.safe_expiry, {}, None)
        self.sim.add_delegation(delegator, role, targets)

    def _init_updater(self, config: Optional[UpdaterConfig] = None) -> Updater:
        with open(os.path.join(self.metadata_dir, "root.json"), "bw") as f:
            f.write(self.sim.signed_roots[0])

        return Updater(
            self.metadata_dir,
            "https://example.com/metadata/",
            self.targets_dir,
            "https://example.com/targets/",
            self.sim,
            config,
        )

    def _local_sha256(self, role: str) -> str:
        """SHA-256 of the exact metadata bytes the Updater persisted."""
        with open(os.path.join(self.metadata_dir, f"{role}.json"), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def _query(
        self, updater: Updater, target_path: str
    ) -> Tuple[TargetFile, TargetQueryProof]:
        """Query with proof, asserting the target is found."""
        result = updater.get_targetinfo_with_proof(target_path)
        assert result is not None
        return result

    def _delegated_keyids(self, delegator: str, role: str) -> List[str]:
        """Keyids that ``delegator`` delegated to ``role`` in the repo."""
        if delegator == "root":
            return self.sim.root.roles[role].keyids
        if delegator == "targets":
            delegations = self.sim.targets.delegations
        else:
            delegations = self.sim.md_delegates[delegator].signed.delegations
        assert delegations is not None
        if delegations.roles is not None:
            return delegations.roles[role].keyids
        assert delegations.succinct_roles is not None
        return delegations.succinct_roles.keyids

    def _assert_chain(
        self,
        proof: TargetQueryProof,
        expected_roles: List[str],
        expected_delegators: List[str],
    ) -> None:
        """Assert chain structure, versions, hashes and verified keyids."""
        self.assertEqual([a.role_name for a in proof.chain], expected_roles)
        self.assertEqual(
            [a.delegator_name for a in proof.chain], expected_delegators
        )
        for attestation in proof.chain:
            role = attestation.role_name
            # version matches the repository state
            if role == "root":
                self.assertEqual(attestation.version, self.sim.root.version)
            elif role == "targets":
                self.assertEqual(attestation.version, self.sim.targets.version)
            else:
                self.assertEqual(
                    attestation.version,
                    self.sim.md_delegates[role].signed.version,
                )
            # hash is over the exact original metadata bytes
            self.assertEqual(attestation.sha256, self._local_sha256(role))
            # keyids are the ones that really signed, out of the keyids
            # the delegator authorized for this exact delegation
            authorized = self._delegated_keyids(
                attestation.delegator_name, role
            )
            expected_keyids = sorted(
                k for k in self.sim.signers[role] if k in authorized
            )
            self.assertEqual(sorted(attestation.keyids), expected_keyids)
            self.assertGreaterEqual(len(attestation.keyids), 1)

    def test_basic_delegation_proof(self) -> None:
        self._add_delegation("targets", "A")
        self.sim.add_target("A", b"target content", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        targetinfo, proof = self._query(updater, "file.txt")

        # Result matches the legacy interface
        legacy = updater.get_targetinfo("file.txt")
        self.assertEqual(targetinfo, legacy)

        self._assert_chain(
            proof, ["root", "targets", "A"], ["root", "root", "targets"]
        )
        self.assertEqual(proof.target_path, "file.txt")
        self.assertEqual(proof.length, len(b"target content"))
        self.assertEqual(
            proof.hashes["sha256"],
            hashlib.sha256(b"target content").hexdigest(),
        )
        self.assertEqual(proof.length, targetinfo.length)
        self.assertEqual(dict(proof.hashes), targetinfo.hashes)

    def test_target_in_top_level_targets(self) -> None:
        self.sim.add_target("targets", b"data", "top.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        _, proof = self._query(updater, "top.txt")
        self._assert_chain(proof, ["root", "targets"], ["root", "root"])

    def test_not_found_returns_none(self) -> None:
        self._add_delegation("targets", "A")
        self.sim.update_snapshot()
        updater = self._init_updater()

        # Complete search, target absent: None, not an error
        self.assertIsNone(updater.get_targetinfo_with_proof("missing.txt"))
        self.assertIsNone(updater.get_targetinfo("missing.txt"))

    def test_terminating_delegation_blocks_later_candidates(self) -> None:
        # A is terminating and matches "*": B must never be consulted,
        # so the target that only exists in B is reported as not found.
        self._add_delegation("targets", "A", terminating=True)
        self._add_delegation("targets", "B")
        self.sim.add_target("B", b"hidden", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        self.assertIsNone(updater.get_targetinfo_with_proof("file.txt"))
        self.assertIsNone(updater.get_targetinfo("file.txt"))
        fetched_roles = [role for role, _ in self.sim.fetch_tracker.metadata]
        self.assertNotIn("B", fetched_roles)

        # A target in A is found with a proof through A only
        self.sim.add_target("A", b"visible", "other.txt")
        self.sim.md_delegates["A"].signed.version += 1
        self.sim.update_snapshot()
        updater = self._init_updater()
        _, proof = self._query(updater, "other.txt")
        self._assert_chain(
            proof, ["root", "targets", "A"], ["root", "root", "targets"]
        )

    def test_diamond_delegation(self) -> None:
        # targets delegates to X and Y; both delegate to A. The proof must
        # reflect the single path actually taken, not a splice of both.
        self._add_delegation("targets", "X")
        self._add_delegation("targets", "Y")
        self._add_delegation("X", "A")
        self._add_delegation("Y", "A")
        self.sim.add_target("A", b"diamond", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        targetinfo, proof = self._query(updater, "file.txt")
        self.assertEqual(targetinfo, updater.get_targetinfo("file.txt"))

        # X is delegated before Y, so the walk authorizes A through X
        self._assert_chain(
            proof,
            ["root", "targets", "X", "A"],
            ["root", "root", "targets", "X"],
        )

    def test_delegation_cycle(self) -> None:
        # A -> B -> A cycle: search must terminate and the proof must
        # contain each role only once.
        self._add_delegation("targets", "A")
        self._add_delegation("A", "B")
        self._add_delegation("B", "A")
        self.sim.add_target("B", b"cycle", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        _, proof = self._query(updater, "file.txt")
        self._assert_chain(
            proof,
            ["root", "targets", "A", "B"],
            ["root", "root", "targets", "A"],
        )

    def test_hash_bin_delegation(self) -> None:
        self.sim.add_succinct_roles("targets", 2, "bin")
        delegations = self.sim.targets.delegations
        assert delegations is not None
        succinct_roles = delegations.succinct_roles
        assert succinct_roles is not None
        bin_name = succinct_roles.get_role_for_target("file.txt")
        self.sim.add_target(bin_name, b"binned", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        targetinfo, proof = self._query(updater, "file.txt")
        self.assertEqual(targetinfo, updater.get_targetinfo("file.txt"))
        self._assert_chain(
            proof,
            ["root", "targets", bin_name],
            ["root", "root", "targets"],
        )

    def test_cache_hit_still_gives_true_source(self) -> None:
        self._add_delegation("targets", "A")
        self.sim.add_target("A", b"one", "one.txt")
        self.sim.add_target("A", b"two", "two.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        _, first_proof = self._query(updater, "one.txt")
        fetches_after_first = len(self.sim.fetch_tracker.metadata)

        _, second_proof = self._query(updater, "two.txt")
        # "A" metadata was served only once: second query hit the cache
        a_fetches = [
            role for role, _ in self.sim.fetch_tracker.metadata if role == "A"
        ]
        new_fetches = [
            role
            for role, _ in self.sim.fetch_tracker.metadata[fetches_after_first:]
        ]
        self.assertEqual(len(a_fetches), 1)
        self.assertNotIn("A", new_fetches)

        # The cached query still reports the real authorization chain
        self.assertEqual(second_proof.chain, first_proof.chain)
        self._assert_chain(
            second_proof, ["root", "targets", "A"], ["root", "root", "targets"]
        )

    def test_bad_signature_raises_and_leaves_no_proof(self) -> None:
        self._add_delegation("targets", "A")
        self.sim.add_target("A", b"data", "file.txt")
        self.sim.update_snapshot()

        # Replace A's signer with a rogue key that is not delegated
        original_signers = dict(self.sim.signers["A"])
        rogue = CryptoSigner.generate_ed25519()
        self.sim.signers["A"] = {rogue.public_key.keyid: rogue}

        updater = self._init_updater()
        with self.assertRaises(UnsignedMetadataError):
            updater.get_targetinfo_with_proof("file.txt")
        with self.assertRaises(UnsignedMetadataError):
            updater.get_targetinfo("file.txt")

        # No partial state: once the repository signs correctly again,
        # the same query succeeds with a valid proof
        self.sim.signers["A"] = original_signers

        _, proof = self._query(updater, "file.txt")
        self.assertEqual(
            sorted(proof.chain[-1].keyids), sorted(original_signers)
        )

    def test_keyids_are_verified_not_claimed(self) -> None:
        # A has two delegated keys but only one signs: the proof must
        # contain only the keyid that actually produced a valid signature.
        self._add_delegation("targets", "A")
        non_signing = CryptoSigner.generate_ed25519()
        self.sim.targets.add_key(non_signing.public_key, "A")
        self.sim.add_target("A", b"data", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        _, proof = self._query(updater, "file.txt")
        signing_keyids = sorted(self.sim.signers["A"])
        self.assertEqual(sorted(proof.chain[-1].keyids), signing_keyids)
        self.assertNotIn(non_signing.public_key.keyid, proof.chain[-1].keyids)

    def test_max_delegations_boundary(self) -> None:
        # Chain targets -> r1 -> r2 -> r3, target in r3: the walk must
        # visit 4 roles, so max_delegations=3 suffices, 2 does not.
        self._add_delegation("targets", "r1")
        self._add_delegation("r1", "r2")
        self._add_delegation("r2", "r3")
        self.sim.add_target("r3", b"deep", "file.txt")
        self.sim.update_snapshot()

        updater = self._init_updater(UpdaterConfig(max_delegations=3))
        _, proof = self._query(updater, "file.txt")
        self._assert_chain(
            proof,
            ["root", "targets", "r1", "r2", "r3"],
            ["root", "root", "targets", "r1", "r2"],
        )

        # Budget exhausted: incomplete search must not report "not found"
        updater = self._init_updater(UpdaterConfig(max_delegations=2))
        with self.assertRaises(MaxDelegationsExceededError):
            updater.get_targetinfo_with_proof("file.txt")
        # Legacy interface keeps its compatible behavior
        updater = self._init_updater(UpdaterConfig(max_delegations=2))
        self.assertIsNone(updater.get_targetinfo("file.txt"))

    def test_result_mutation_does_not_pollute_updater(self) -> None:
        self._add_delegation("targets", "A")
        self.sim.add_target("A", b"content", "file.txt")
        self.sim.update_snapshot()
        updater = self._init_updater()

        targetinfo, proof = self._query(updater, "file.txt")
        original_length = targetinfo.length
        original_hash = proof.hashes["sha256"]

        # Proof is immutable
        with self.assertRaises(FrozenInstanceError):
            proof.chain = ()  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            proof.chain[0].keyids = ()  # type: ignore[misc]
        with self.assertRaises(TypeError):
            proof.hashes["sha256"] = "0" * 64  # type: ignore[index]

        # The returned TargetFile is a detached copy
        targetinfo.length = 1
        targetinfo.hashes["sha256"] = "0" * 64

        # Subsequent queries are unaffected
        targetinfo2, proof2 = self._query(updater, "file.txt")
        self.assertEqual(targetinfo2.length, original_length)
        self.assertEqual(proof2.hashes["sha256"], original_hash)
        legacy = updater.get_targetinfo("file.txt")
        assert legacy is not None
        self.assertEqual(legacy.length, original_length)


if __name__ == "__main__":
    unittest.main()
