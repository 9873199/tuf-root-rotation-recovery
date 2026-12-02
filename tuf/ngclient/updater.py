# Copyright 2020, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Client update workflow implementation.

The ``Updater`` class provides an implementation of the
`TUF client workflow
<https://theupdateframework.github.io/specification/latest/#detailed-client-workflow>`_.
``Updater`` provides an API to query available targets and to download them in a
secure manner: All downloaded files are verified by signed metadata.

High-level description of ``Updater`` functionality:
  * Initializing an ``Updater`` loads and validates the trusted local root
    metadata: This root metadata is used as the source of trust for all other
    metadata.
  * ``refresh()`` can optionally be called to update and load all top-level
    metadata as described in the specification, using both locally cached
    metadata and metadata downloaded from the remote repository. If refresh is
    not done explicitly, it will happen automatically during the first target
    info lookup.
  * ``Updater`` can be used to download targets. For each target:

      * ``Updater.get_targetinfo()`` is first used to find information about a
        specific target. This will load new targets metadata as needed (from
        local cache or remote repository).
      * ``Updater.find_cached_target()`` can optionally be used to check if a
        target file is already locally cached.
      * ``Updater.download_target()`` downloads a target file and ensures it is
        verified correct by the metadata.

Note that applications using ``Updater`` should be 'single instance'
applications: running multiple instances that use the same cache directories at
the same time is not supported.

A simple example of using the Updater to implement a Python TUF client that
downloads target files is available in `examples/client
<https://github.com/theupdateframework/python-tuf/tree/develop/examples/client>`_.
"""

import contextlib
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple, cast
from urllib import parse

from tuf.api import exceptions
from tuf.api.metadata import Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.ngclient._internal import requests_fetcher, trusted_metadata_set
from tuf.ngclient.config import EnvelopeType, UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.proof import (
    QueryStatus,
    TargetQueryResult,
    build_query_proof,
)

logger = logging.getLogger(__name__)


@dataclass
class _WalkResult:
    """Internal result of the pre-order depth-first delegation walk."""

    target: Optional[TargetFile]
    chain: Tuple[Tuple[str, str], ...]
    budget_exhausted: bool
    remaining_roles: int


class Updater:
    """Creates a new ``Updater`` instance and loads trusted root metadata.

    Args:
        metadata_dir: Local metadata directory. Directory must be
            writable and it must contain a trusted root.json file
        metadata_base_url: Base URL for all remote metadata downloads
        target_dir: Local targets directory. Directory must be writable. It
            will be used as the default target download directory by
            ``find_cached_target()`` and ``download_target()``
        target_base_url: ``Optional``; Default base URL for all remote target
            downloads. Can be individually set in ``download_target()``
        fetcher: ``Optional``; ``FetcherInterface`` implementation used to
            download both metadata and targets. Default is ``RequestsFetcher``
        config: ``Optional``; ``UpdaterConfig`` could be used to setup common
            configuration options.

    Raises:
        OSError: Local root.json cannot be read
        RepositoryError: Local root.json is invalid
    """

    def __init__(
        self,
        metadata_dir: str,
        metadata_base_url: str,
        target_dir: Optional[str] = None,
        target_base_url: Optional[str] = None,
        fetcher: Optional[FetcherInterface] = None,
        config: Optional[UpdaterConfig] = None,
    ):
        self._dir = metadata_dir
        self._metadata_base_url = _ensure_trailing_slash(metadata_base_url)
        self.target_dir = target_dir
        if target_base_url is None:
            self._target_base_url = None
        else:
            self._target_base_url = _ensure_trailing_slash(target_base_url)

        self.config = config or UpdaterConfig()

        if fetcher is not None:
            self._fetcher = fetcher
        else:
            self._fetcher = requests_fetcher.RequestsFetcher(
                app_user_agent=self.config.app_user_agent
            )

        supported_envelopes = [EnvelopeType.METADATA, EnvelopeType.SIMPLE]
        if self.config.envelope_type not in supported_envelopes:
            raise ValueError(
                f"config: envelope_type must be one of {supported_envelopes}, "
                f"got '{self.config.envelope_type}'"
            )

        # Read trusted local root metadata
        data = self._load_local_metadata(Root.type)

        self._trusted_set = trusted_metadata_set.TrustedMetadataSet(
            data, self.config.envelope_type
        )

        # Exact original metadata bytes (as loaded from disk or downloaded)
        # keyed by role name. This is evidence for query proofs: the trusted
        # set keeps only the verified payload objects and discards the
        # signature envelopes, so the original bytes must be retained here
        # to hash them and to re-verify a chain edge against its own
        # delegator (including cached roles reached via another parent).
        self._role_raw_metadata: Dict[str, bytes] = {}

    def refresh(self) -> None:
        """Refresh top-level metadata.

        Downloads, verifies, and loads metadata for the top-level roles in the
        specified order (root -> timestamp -> snapshot -> targets) implementing
        all the checks required in the TUF client workflow.

        A ``refresh()`` can be done only once during the lifetime of an Updater.
        If ``refresh()`` has not been explicitly called before the first
        ``get_targetinfo()`` call, it will be done implicitly at that time.

        The metadata for delegated roles is not updated by ``refresh()``:
        that happens on demand during ``get_targetinfo()``. However, if the
        repository uses `consistent_snapshot
        <https://theupdateframework.github.io/specification/latest/#consistent-snapshots>`_,
        then all metadata downloaded by the Updater will use the same consistent
        repository state.

        Raises:
            OSError: New metadata could not be written to disk
            RepositoryError: Metadata failed to verify in some way
            DownloadError: Download of a metadata file failed in some way
        """

        self._load_root()
        self._load_timestamp()
        self._load_snapshot()
        self._load_targets(Targets.type, Root.type)

    def _generate_target_file_path(self, targetinfo: TargetFile) -> str:
        if self.target_dir is None:
            raise ValueError("target_dir must be set if filepath is not given")

        # Use URL encoded target path as filename
        filename = parse.quote(targetinfo.path, "")
        return os.path.join(self.target_dir, filename)

    def get_targetinfo(self, target_path: str) -> Optional[TargetFile]:
        """Return ``TargetFile`` instance with information for ``target_path``.

        The return value can be used as an argument to
        ``download_target()`` and ``find_cached_target()``.

        If ``refresh()`` has not been called before calling
        ``get_targetinfo()``, the refresh will be done implicitly.

        As a side-effect this method downloads all the additional (delegated
        targets) metadata it needs to return the target information.

        Args:
            target_path: `path-relative-URL string
                <https://url.spec.whatwg.org/#path-relative-url-string>`_
                that uniquely identifies the target within the repository.

        Raises:
            OSError: New metadata could not be written to disk
            RepositoryError: Metadata failed to verify in some way
            DownloadError: Download of a metadata file failed in some way

        Returns:
            ``TargetFile`` instance or ``None``.
        """

        if Targets.type not in self._trusted_set:
            self.refresh()
        return self._preorder_depth_first_walk(target_path)

    def get_targetinfo_with_proof(self, target_path: str) -> TargetQueryResult:
        """Return target information together with an immutable query proof.

        This is the proof-aware counterpart of :meth:`get_targetinfo`: it
        runs the exact same TUF pre-order depth-first delegation search
        (same ordering, path and hash-prefix matching, terminating
        delegations and ``max_delegations`` budget) and, on a successful
        hit, builds a :class:`~tuf.ngclient.proof.QueryProof` describing the
        actual adopted role chain.

        Unlike :meth:`get_targetinfo`, search failures are returned as a
        :class:`~tuf.ngclient.proof.TargetQueryResult` with a distinguishing
        ``status`` instead of being raised:

        * ``QueryStatus.FOUND``: ``result.target`` is an independent copy
          of the :class:`~tuf.api.metadata.TargetFile` and ``result.proof``
          is the immutable authorization proof.
        * ``QueryStatus.NOT_FOUND``: the search completed under all TUF
          rules and no applicable role provides the target.
        * ``QueryStatus.BUDGET_EXHAUSTED``: the ``max_delegations`` budget
          stopped the search while roles remained unvisited; this is an
          incomplete search and must not be reported as absence.
        * ``QueryStatus.METADATA_FETCH_FAILED``: metadata could not be read
          or downloaded (``DownloadError``/``OSError``).
        * ``QueryStatus.INVALID_SIGNATURE``: metadata failed signature
          threshold verification.
        * ``QueryStatus.METADATA_INVALID``: another metadata validation
          failed (version, expiry, hash or parsing).

        Unsuccessful results never carry a proof. The returned target is a
        deep copy, so mutating it or the proof cannot affect later queries
        on this ``Updater``.

        Args:
            target_path: path-relative-URL string identifying the target.

        Returns:
            A ``TargetQueryResult`` describing the query outcome.
        """
        try:
            if Targets.type not in self._trusted_set:
                self.refresh()
            walk_result = self._depth_first_walk(target_path)
            return self._build_proven_result(target_path, walk_result)
        except (
            exceptions.RepositoryError,
            exceptions.DownloadError,
            OSError,
        ) as e:
            logger.warning("Proven query for %s failed: %s", target_path, e)
            return _proven_query_error_result(e)

    def _build_proven_result(
        self, target_path: str, walk_result: _WalkResult
    ) -> TargetQueryResult:
        """Build the result for a completed walk (hit, miss or budget stop)."""
        if walk_result.target is None:
            if walk_result.budget_exhausted:
                logger.debug(
                    "Proven query for %s exhausted delegation budget with "
                    "%d roles left",
                    target_path,
                    walk_result.remaining_roles,
                )
                return TargetQueryResult.failure(
                    QueryStatus.BUDGET_EXHAUSTED,
                    f"Search for '{target_path}' stopped at the "
                    f"max_delegations limit ({self.config.max_delegations}) "
                    f"with {walk_result.remaining_roles} role(s) unvisited",
                    remaining_roles=walk_result.remaining_roles,
                )
            return TargetQueryResult.not_found()

        proof = build_query_proof(
            target_path=target_path,
            target=walk_result.target,
            chain=walk_result.chain,
            raw_metadata_by_role=self._role_raw_metadata,
            trusted_metadata=self._trusted_set,
            envelope_type=self.config.envelope_type,
        )
        return TargetQueryResult.found(walk_result.target, proof)

    def find_cached_target(
        self,
        targetinfo: TargetFile,
        filepath: Optional[str] = None,
    ) -> Optional[str]:
        """Check whether a local file is an up to date target.

        Args:
            targetinfo: ``TargetFile`` from ``get_targetinfo()``.
            filepath: Local path to file. If ``None``, a file path is
                generated based on ``target_dir`` constructor argument.

        Raises:
            ValueError: Incorrect arguments

        Returns:
            Local file path if the file is an up to date target file.
            ``None`` if file is not found or it is not up to date.
        """

        if filepath is None:
            filepath = self._generate_target_file_path(targetinfo)

        try:
            with open(filepath, "rb") as target_file:
                targetinfo.verify_length_and_hashes(target_file)
            return filepath
        except (OSError, exceptions.LengthOrHashMismatchError):
            return None

    def download_target(
        self,
        targetinfo: TargetFile,
        filepath: Optional[str] = None,
        target_base_url: Optional[str] = None,
    ) -> str:
        """Download the target file specified by ``targetinfo``.

        Args:
            targetinfo: ``TargetFile`` from ``get_targetinfo()``.
            filepath: Local path to download into. If ``None``, the file is
                downloaded into directory defined by ``target_dir`` constructor
                argument using a generated filename. If file already exists,
                it is overwritten.
            target_base_url: Base URL used to form the final target
                download URL. Default is the value provided in ``Updater()``

        Raises:
            ValueError: Invalid arguments
            DownloadError: Download of the target file failed in some way
            RepositoryError: Downloaded target failed to be verified in some way
            OSError: Failed to write target to file

        Returns:
            Local path to downloaded file
        """

        if filepath is None:
            filepath = self._generate_target_file_path(targetinfo)

        if target_base_url is None:
            if self._target_base_url is None:
                raise ValueError(
                    "target_base_url must be set in either "
                    "download_target() or constructor"
                )

            target_base_url = self._target_base_url
        else:
            target_base_url = _ensure_trailing_slash(target_base_url)

        target_filepath = targetinfo.path
        consistent_snapshot = self._trusted_set.root.consistent_snapshot
        if consistent_snapshot and self.config.prefix_targets_with_hash:
            hashes = list(targetinfo.hashes.values())
            dirname, sep, basename = target_filepath.rpartition("/")
            target_filepath = f"{dirname}{sep}{hashes[0]}.{basename}"
        full_url = f"{target_base_url}{target_filepath}"

        with self._fetcher.download_file(
            full_url, targetinfo.length
        ) as target_file:
            targetinfo.verify_length_and_hashes(target_file)

            target_file.seek(0)
            with open(filepath, "wb") as destination_file:
                shutil.copyfileobj(target_file, destination_file)

        logger.debug("Downloaded target %s", targetinfo.path)
        return filepath

    def _download_metadata(
        self, rolename: str, length: int, version: Optional[int] = None
    ) -> bytes:
        """Download a metadata file and return it as bytes."""
        encoded_name = parse.quote(rolename, "")
        if version is None:
            url = f"{self._metadata_base_url}{encoded_name}.json"
        else:
            url = f"{self._metadata_base_url}{version}.{encoded_name}.json"
        return self._fetcher.download_bytes(url, length)

    def _load_local_metadata(self, rolename: str) -> bytes:
        encoded_name = parse.quote(rolename, "")
        with open(os.path.join(self._dir, f"{encoded_name}.json"), "rb") as f:
            return f.read()

    def _persist_metadata(self, rolename: str, data: bytes) -> None:
        """Write metadata to disk atomically to avoid data loss."""
        temp_file_name: Optional[str] = None
        try:
            # encode the rolename to avoid issues with e.g. path separators
            encoded_name = parse.quote(rolename, "")
            filename = os.path.join(self._dir, f"{encoded_name}.json")
            with tempfile.NamedTemporaryFile(
                dir=self._dir, delete=False
            ) as temp_file:
                temp_file_name = temp_file.name
                temp_file.write(data)
            os.replace(temp_file.name, filename)
        except OSError as e:
            # remove tempfile if we managed to create one,
            # then let the exception happen
            if temp_file_name is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(temp_file_name)
            raise e

    def _load_root(self) -> None:
        """Load remote root metadata.

        Sequentially load and persist on local disk every newer root metadata
        version available on the remote.
        """

        # Update the root role
        lower_bound = self._trusted_set.root.version + 1
        upper_bound = lower_bound + self.config.max_root_rotations

        for next_version in range(lower_bound, upper_bound):
            try:
                data = self._download_metadata(
                    Root.type,
                    self.config.root_max_length,
                    next_version,
                )
                self._trusted_set.update_root(data)
                self._persist_metadata(Root.type, data)

            except exceptions.DownloadHTTPError as exception:
                if exception.status_code not in {403, 404}:
                    raise
                # 404/403 means current root is newest available
                break

    def _load_timestamp(self) -> None:
        """Load local and remote timestamp metadata."""
        try:
            data = self._load_local_metadata(Timestamp.type)
            self._trusted_set.update_timestamp(data)
        except (OSError, exceptions.RepositoryError) as e:
            # Local timestamp does not exist or is invalid
            logger.debug("Local timestamp not valid as final: %s", e)

        # Load from remote (whether local load succeeded or not)
        data = self._download_metadata(
            Timestamp.type, self.config.timestamp_max_length
        )
        try:
            self._trusted_set.update_timestamp(data)
        except exceptions.EqualVersionNumberError:
            # If the new timestamp version is the same as current, discard the
            # new timestamp. This is normal and it shouldn't raise any error.
            return

        self._persist_metadata(Timestamp.type, data)

    def _load_snapshot(self) -> None:
        """Load local (and if needed remote) snapshot metadata."""
        try:
            data = self._load_local_metadata(Snapshot.type)
            self._trusted_set.update_snapshot(data, trusted=True)
            logger.debug("Local snapshot is valid: not downloading new one")
        except (OSError, exceptions.RepositoryError) as e:
            # Local snapshot does not exist or is invalid: update from remote
            logger.debug("Local snapshot not valid as final: %s", e)

            snapshot_meta = self._trusted_set.timestamp.snapshot_meta
            length = snapshot_meta.length or self.config.snapshot_max_length
            version = None
            if self._trusted_set.root.consistent_snapshot:
                version = snapshot_meta.version

            data = self._download_metadata(Snapshot.type, length, version)
            self._trusted_set.update_snapshot(data)
            self._persist_metadata(Snapshot.type, data)

    def _load_targets(self, role: str, parent_role: str) -> Targets:
        """Load local (and if needed remote) metadata for ``role``."""

        # Avoid loading 'role' more than once during "get_targetinfo"
        if role in self._trusted_set:
            return cast(Targets, self._trusted_set[role])

        try:
            data = self._load_local_metadata(role)
            delegated_targets = self._trusted_set.update_delegated_targets(
                data, role, parent_role
            )
            self._role_raw_metadata[role] = data
            logger.debug("Local %s is valid: not downloading new one", role)
            return delegated_targets
        except (OSError, exceptions.RepositoryError) as e:
            # Local 'role' does not exist or is invalid: update from remote
            logger.debug("Failed to load local %s: %s", role, e)

            snapshot = self._trusted_set.snapshot
            metainfo = snapshot.meta.get(f"{role}.json")
            if metainfo is None:
                raise exceptions.RepositoryError(
                    f"Role {role} was delegated but is not part of snapshot"
                ) from None

            length = metainfo.length or self.config.targets_max_length
            version = None
            if self._trusted_set.root.consistent_snapshot:
                version = metainfo.version

            data = self._download_metadata(role, length, version)
            delegated_targets = self._trusted_set.update_delegated_targets(
                data, role, parent_role
            )
            self._role_raw_metadata[role] = data
            self._persist_metadata(role, data)

            return delegated_targets

    def _preorder_depth_first_walk(
        self, target_filepath: str
    ) -> Optional[TargetFile]:
        """Interrogate the delegation tree and return the matching target.

        Interrogates the tree of target delegations in order of appearance
        (which implicitly order trustworthiness), and returns the matching
        target found in the most trusted role, or ``None``.
        """
        return self._depth_first_walk(target_filepath).target

    def _depth_first_walk(self, target_filepath: str) -> _WalkResult:
        """Run the TUF pre-order depth-first delegation search.

        The search order, path/hash-prefix matching, terminating delegation
        handling, cycle prevention and ``max_delegations`` budget are exactly
        the rules used by :meth:`get_targetinfo`. In addition to the found
        target, the result carries the adopted ``(role, delegator)`` chain
        and a flag indicating whether the budget stopped the search while
        roles were still waiting.
        """

        # Stack frames are (role name, parent role, adopted chain of
        # (role, parent) edges above this frame). The chain is carried with
        # the frame so that a role reachable through several parents keeps
        # the path that actually selected it.
        delegations_to_visit: List[
            Tuple[str, str, Tuple[Tuple[str, str], ...]]
        ] = [(Targets.type, Root.type, ())]
        visited_role_names: Set[str] = set()

        # Preorder depth-first traversal of the graph of target delegations.
        while (
            len(visited_role_names) <= self.config.max_delegations
            and len(delegations_to_visit) > 0
        ):
            # Pop the role name from the top of the stack.
            role_name, parent_role, parent_chain = delegations_to_visit.pop(-1)

            # Skip any visited current role to prevent cycles.
            if role_name in visited_role_names:
                logger.debug("Skipping visited current role %s", role_name)
                continue

            # The metadata for 'role_name' must be downloaded/updated before
            # its targets, delegations, and child roles can be inspected.
            targets = self._load_targets(role_name, parent_role)

            target = targets.targets.get(target_filepath)
            current_chain = (*parent_chain, (role_name, parent_role))

            if target is not None:
                logger.debug("Found target in current role %s", role_name)
                return _WalkResult(
                    target=target,
                    chain=current_chain,
                    budget_exhausted=False,
                    remaining_roles=len(delegations_to_visit),
                )

            # After preorder check, add current role to set of visited roles.
            visited_role_names.add(role_name)

            if targets.delegations is not None:
                child_roles_to_visit = []
                # NOTE: This may be a slow operation if there are many
                # delegated roles.
                for (
                    child_name,
                    terminating,
                ) in targets.delegations.get_roles_for_target(target_filepath):
                    logger.debug("Adding child role %s", child_name)
                    child_roles_to_visit.append(
                        (child_name, role_name, current_chain)
                    )
                    if terminating:
                        logger.debug("Not backtracking to other roles")
                        delegations_to_visit = []
                        break
                # Push 'child_roles_to_visit' in reverse order of appearance
                # onto 'delegations_to_visit'.  Roles are popped from the end of
                # the list.
                child_roles_to_visit.reverse()
                delegations_to_visit.extend(child_roles_to_visit)

        budget_exhausted = len(delegations_to_visit) > 0
        if budget_exhausted:
            logger.debug(
                "%d roles left to visit, but allowed at most %d delegations",
                len(delegations_to_visit),
                self.config.max_delegations,
            )

        # If this point is reached then target is not found. A non-empty
        # stack means the delegation budget (not the search itself) stopped
        # the traversal: the absence of the target is then unproven.
        return _WalkResult(
            target=None,
            chain=(),
            budget_exhausted=budget_exhausted,
            remaining_roles=len(delegations_to_visit),
        )


def _ensure_trailing_slash(url: str) -> str:
    """Return url guaranteed to end in a slash."""
    return url if url.endswith("/") else f"{url}/"


def _proven_query_error_result(error: Exception) -> TargetQueryResult:
    """Classify a query-time failure into a distinct proof result status."""
    if isinstance(error, exceptions.UnsignedMetadataError):
        return TargetQueryResult.failure(
            QueryStatus.INVALID_SIGNATURE,
            str(error),
            error_type=type(error).__name__,
        )
    if isinstance(error, (exceptions.DownloadError, OSError)):
        return TargetQueryResult.failure(
            QueryStatus.METADATA_FETCH_FAILED,
            f"{type(error).__name__}: {error}",
            error_type=type(error).__name__,
        )
    return TargetQueryResult.failure(
        QueryStatus.METADATA_INVALID,
        str(error),
        error_type=type(error).__name__,
    )
