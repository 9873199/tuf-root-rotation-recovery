# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Immutable target query proofs for the ngclient ``Updater``.

A query proof is the evidence behind a successful
:meth:`tuf.ngclient.Updater.get_targetinfo_with_proof` call. It records the
exact delegation chain that authorized the target lookup:

* the role chain actually traversed (top-level ``targets`` first, then each
  delegated role on the adopted path),
* for every role, the metadata version and the SHA-256 of the exact original
  metadata bytes that were loaded (the wire/disk file, never a
  re-serialization),
* the signing keyids that were cryptographically verified against that
  role's delegation threshold, and
* the final target's length and digests.

The proof value objects are immutable and contain only plain data (strings,
integers, tuples and a read-only mapping): they never reference the live
``Updater`` or its mutable metadata objects, so displaying or storing a
proof cannot affect later queries.
"""

import copy
import hashlib
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

from securesystemslib.signer import Signature

from tuf.api import exceptions
from tuf.api.dsse import SimpleEnvelope
from tuf.api.metadata import Metadata, Root, Signed, TargetFile, Targets
from tuf.ngclient.config import EnvelopeType


class QueryStatus(str, Enum):
    """Outcome of a proven target query.

    ``FOUND`` and ``NOT_FOUND`` are the only outcomes of a completed search:
    ``NOT_FOUND`` means the applicable delegation graph was searched
    according to the TUF rules. The other statuses describe an incomplete
    search and must never be interpreted as "the target does not exist".
    """

    FOUND = "found"
    NOT_FOUND = "not_found"
    BUDGET_EXHAUSTED = "budget_exhausted"
    METADATA_FETCH_FAILED = "metadata_fetch_failed"
    INVALID_SIGNATURE = "invalid_signature"
    METADATA_INVALID = "metadata_invalid"


@dataclass(frozen=True)
class RoleProof:
    """Verified authorization evidence for one role on the adopted chain.

    Attributes:
        role: Name of the metadata role (e.g. ``"targets"`` or ``"A"``).
        delegator: Name of the role that delegated to ``role``
            (``"root"`` for the top-level targets role).
        version: Version of the role metadata as read from the original
            signed payload.
        metadata_sha256: SHA-256 hex digest of the exact original metadata
            file bytes (as downloaded or read from disk).
        threshold: Signature threshold required by the delegating role.
        authorized_keyids: Keyids allowed to sign this role by the
            delegation (or the root role definition).
        verified_keyids: Keyids in ``authorized_keyids`` whose signatures
            over the exact verified payload were cryptographically valid.
            At least ``threshold`` keyids are present for a successful
            query.
    """

    role: str
    delegator: str
    version: int
    metadata_sha256: str
    threshold: int
    authorized_keyids: Tuple[str, ...]
    verified_keyids: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "role": self.role,
            "delegator": self.delegator,
            "version": self.version,
            "metadata_sha256": self.metadata_sha256,
            "threshold": self.threshold,
            "authorized_keyids": list(self.authorized_keyids),
            "verified_keyids": list(self.verified_keyids),
        }


@dataclass(frozen=True)
class QueryProof:
    """Immutable proof that a target was authorized by the TUF chain.

    Attributes:
        target_path: Requested target path.
        target_length: Length of the target file in bytes, taken from the
            final role's ``TargetFile`` metadata.
        target_hashes: Hash algorithm names to digests of the target, taken
            from the final role's ``TargetFile`` metadata.
        chain: Per-role evidence in traversal order, starting with the
            top-level ``targets`` role and ending with the role that
            contained the target.
    """

    target_path: str
    target_length: int
    target_hashes: Mapping[str, str]
    chain: Tuple[RoleProof, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.target_hashes, MappingProxyType):
            object.__setattr__(
                self,
                "target_hashes",
                MappingProxyType(dict(self.target_hashes)),
            )

    @property
    def roles(self) -> Tuple[str, ...]:
        """Return the role names on the adopted chain in traversal order."""
        return tuple(role_proof.role for role_proof in self.chain)

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "target_path": self.target_path,
            "target_length": self.target_length,
            "target_hashes": dict(self.target_hashes),
            "chain": [role_proof.to_dict() for role_proof in self.chain],
        }


@dataclass(frozen=True)
class TargetQueryResult:
    """Result of ``Updater.get_targetinfo_with_proof``.

    A successful result has status ``QueryStatus.FOUND`` and both ``target``
    (an independent deep copy of the ``TargetFile``, safe to mutate) and
    ``proof`` (immutable). Every other status is a failure or an
    authoritative absence: ``proof`` is always ``None`` for those, and
    ``error`` / ``error_type`` describe the cause.
    """

    status: QueryStatus
    target: Optional[TargetFile] = None
    proof: Optional[QueryProof] = None
    error: Optional[str] = None
    error_type: Optional[str] = None
    remaining_roles: Optional[int] = None

    @property
    def is_found(self) -> bool:
        """Return ``True`` if the target was found and a proof was built."""
        return self.status is QueryStatus.FOUND

    @property
    def complete(self) -> bool:
        """Return ``True`` if the search finished under all TUF rules.

        A completed search either found the target or established that no
        applicable role delegates it. Budget, fetch and signature failures
        are incomplete searches and return ``False``.
        """
        return self.status in (QueryStatus.FOUND, QueryStatus.NOT_FOUND)

    @classmethod
    def found(
        cls, target: TargetFile, proof: QueryProof
    ) -> "TargetQueryResult":
        """Build a successful result with an isolated target copy."""
        return cls(
            status=QueryStatus.FOUND,
            target=copy.deepcopy(target),
            proof=proof,
        )

    @classmethod
    def not_found(cls) -> "TargetQueryResult":
        """Build an authoritative not-found result for a completed search."""
        return cls(status=QueryStatus.NOT_FOUND)

    @classmethod
    def failure(
        cls,
        status: QueryStatus,
        message: str,
        error_type: Optional[str] = None,
        remaining_roles: Optional[int] = None,
    ) -> "TargetQueryResult":
        """Build an unsuccessful result that never contains a proof."""
        return cls(
            status=status,
            error=message,
            error_type=error_type,
            remaining_roles=remaining_roles,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        result: Dict[str, Any] = {
            "status": self.status.value,
            "found": self.is_found,
            "complete": self.complete,
            "error": self.error,
            "error_type": self.error_type,
            "remaining_roles": self.remaining_roles,
        }
        if self.target is not None:
            result["target"] = {
                "path": self.target.path,
                "length": self.target.length,
                "hashes": dict(self.target.hashes),
            }
        if self.proof is not None:
            result["proof"] = self.proof.to_dict()
        return result


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _extract_verified_material(
    data: bytes, envelope_type: EnvelopeType
) -> Tuple[bytes, Dict[str, Signature], Targets]:
    """Parse original metadata bytes into verified payload and signatures.

    The returned payload is the exact byte string used for signature
    verification (canonical JSON payload for traditional ``Metadata``,
    PAE bytes for a ``SimpleEnvelope``). The original ``data`` bytes are
    untouched and are separately hashed for the proof.
    """
    if envelope_type is EnvelopeType.SIMPLE:
        envelope = SimpleEnvelope[Targets].from_bytes(data)
        signed = envelope.get_signed()
        if signed.type != Targets.type:
            raise exceptions.RepositoryError(
                f"Expected targets metadata, got '{signed.type}'"
            )
        return envelope.pae(), dict(envelope.signatures), signed

    metadata = Metadata[Targets].from_bytes(data)
    if metadata.signed.type != Targets.type:
        raise exceptions.RepositoryError(
            f"Expected '{Targets.type}', got '{metadata.signed.type}'"
        )
    return metadata.signed_bytes, dict(metadata.signatures), metadata.signed


def build_role_proof(
    *,
    role_name: str,
    delegator_name: str,
    raw_metadata: bytes,
    delegator: Union[Root, Targets],
    envelope_type: EnvelopeType = EnvelopeType.METADATA,
) -> RoleProof:
    """Verify one metadata level against its delegator and build its proof.

    Signatures are verified cryptographically over the exact payload bytes
    using the delegator's role definition: keyids merely present in the
    signature block but failing verification are never reported.

    Raises:
        UnsignedMetadataError: The verified signatures do not meet the
            threshold for this delegation edge.
    """
    payload, signatures, targets = _extract_verified_material(
        raw_metadata, envelope_type
    )

    role = delegator.get_delegated_role(role_name)
    verification = delegator.get_verification_result(
        role_name, payload, signatures
    )
    if not verification.verified:
        raise exceptions.UnsignedMetadataError(
            f"{role_name} was signed by {len(verification.signed)}/"
            f"{verification.threshold} keys"
        )

    verified_keyids = tuple(
        keyid for keyid in role.keyids if keyid in verification.signed
    )
    return RoleProof(
        role=role_name,
        delegator=delegator_name,
        version=targets.version,
        metadata_sha256=sha256_hex(raw_metadata),
        threshold=role.threshold,
        authorized_keyids=tuple(role.keyids),
        verified_keyids=verified_keyids,
    )


def build_query_proof(
    *,
    target_path: str,
    target: TargetFile,
    chain: Sequence[Tuple[str, str]],
    raw_metadata_by_role: Mapping[str, bytes],
    trusted_metadata: Mapping[str, Signed],
    envelope_type: EnvelopeType = EnvelopeType.METADATA,
) -> QueryProof:
    """Build the immutable proof for an adopted delegation chain.

    Each chain entry is a ``(role_name, delegator_name)`` pair in traversal
    order. Evidence for every level is (re)verified against the delegator
    named by that specific edge, so the same role name reached through
    different parent chains yields parent-specific keyids and never mixes
    evidence from another path.

    Raises:
        RepositoryError: A chain level or its original bytes are unavailable,
            or a level fails verification.
    """
    role_proofs = []
    for role_name, delegator_name in chain:
        try:
            raw_metadata = raw_metadata_by_role[role_name]
        except KeyError:
            raise exceptions.RepositoryError(
                f"Original metadata bytes for role '{role_name}' are not "
                "available to build a query proof"
            ) from None

        try:
            delegator = trusted_metadata[delegator_name]
        except KeyError:
            raise exceptions.RepositoryError(
                f"Delegator role '{delegator_name}' is not in the trusted "
                "metadata set"
            ) from None

        if not isinstance(delegator, (Root, Targets)):
            raise exceptions.RepositoryError(
                f"Role '{delegator_name}' cannot verify delegations"
            )

        role_proofs.append(
            build_role_proof(
                role_name=role_name,
                delegator_name=delegator_name,
                raw_metadata=raw_metadata,
                delegator=delegator,
                envelope_type=envelope_type,
            )
        )

    return QueryProof(
        target_path=target_path,
        target_length=target.length,
        target_hashes=dict(target.hashes),
        chain=tuple(role_proofs),
    )
