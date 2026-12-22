"""Explicit, reversible Linux file responses. No shell or policy-supplied commands."""

from __future__ import annotations

import ctypes
import fnmatch
import hashlib
import os
import re
import stat
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from .collector import read_regular
from .config import policy_directories
from .engine import evaluate
from .models import AgentConfiguration, Finding, PolicyTemplate
from .store import StateStore


class ResponseError(ValueError):
    """An action was refused or could not be completed."""


@contextmanager
def _directory(path: Path):
    # Pin each component individually. O_NOFOLLOW alone covers only the final name.
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _move(src: int, name: str, dst: int, target: str) -> None:
    # rename() can silently replace a file recreated since the scan.
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        raise ResponseError("quarantine requires Linux renameat2")
    rename_noreplace = 1
    if libc.renameat2(src, os.fsencode(name), dst, os.fsencode(target), rename_noreplace):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), target)


def _require_single_file(directory: int, name: str) -> os.stat_result:
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ResponseError("requires a regular file with a single link")
    return info


def _verify(directory: int, name: str, expected: str) -> os.stat_result:
    info = _require_single_file(directory, name)
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        digest, _ = read_regular(fd, info)
        if digest != expected:
            raise ResponseError("file digest changed; refusing action")
    finally:
        os.close(fd)
    return info


def _isolate(parent: int, name: str, vault: int, item_id: str, expected: str) -> None:
    before = _verify(parent, name, expected)
    _move(parent, name, vault, item_id)
    try:
        after = _verify(vault, item_id, expected)
        if not os.path.samestat(before, after):
            raise ResponseError("file was replaced during quarantine")
    except (ResponseError, OSError):
        try:
            _move(vault, item_id, parent, name)
        except (OSError, ResponseError) as exc:
            raise ResponseError(f"rollback blocked; inspect vault entry {item_id}: {exc}") from exc
        raise


def _replace(vault: int, parent: int, name: str, source: Path, expected: str) -> None:
    # Build privately, then publish the exact bytes that passed verification.
    temp = f".repair-{uuid4().hex}"
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=vault)
    try:
        with os.fdopen(fd, "wb") as output:
            source_fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(source_fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(source_fd).st_mode):
                    raise ResponseError("repair source must be a regular file")
                digest = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                    output.write(chunk)
                if digest.hexdigest() != expected:
                    raise ResponseError("repair source does not match the trusted digest")
            output.flush()
            os.fsync(fd)
        _move(vault, temp, parent, name)
    except Exception:
        os.unlink(temp, dir_fd=vault)
        raise


class Responder:
    def __init__(self, store: StateStore, config: AgentConfiguration, config_path: Path):
        if config.agent.mode == "audit":
            raise ResponseError("audit mode does not permit file changes")
        self.store = store
        self.config = config
        self.errors: list[str] = []
        self.vault = store.path.parent / "quarantine"
        self.protected = [
            config_path.resolve(),
            store.path.parent,
            *policy_directories(config_path, config),
        ]
        if not store.verify_event_chain()[0]:
            raise ResponseError("invalid event chain; refusing file changes")

    def _check_path(self, path: Path, protected: list[str]) -> None:
        if str(path.parent) not in self.config.containment.allowedDirectories or path.name == "..":
            raise ResponseError(f"outside allowed directories: {path}")
        if any(path.is_relative_to(p) for p in self.protected) or any(
            path.is_relative_to(p) or fnmatch.fnmatchcase(str(path), p) for p in protected
        ):
            raise ResponseError(f"protected path: {path}")

    @contextmanager
    def _vault(self):
        with _directory(self.vault.parent) as state:
            info = os.fstat(state)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ResponseError(
                    "state directory must be owned by the agent and not writable by others"
                )
            try:
                os.mkdir("quarantine", 0o700, dir_fd=state)
            except FileExistsError:
                pass
            with _directory(self.vault) as vault:
                info = os.fstat(vault)
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ResponseError(
                        "quarantine directory must be private and owned by the agent"
                    )
                yield vault

    def approve(self, finding_id: str, policies: list[PolicyTemplate]) -> Iterator[str]:
        old = self.store.get_finding(finding_id)
        if not old or old["status"] != "open" or old["mode"] != "approval":
            raise ResponseError("expected an open approval finding")
        for policy in policies:
            if (
                policy.metadata.id != old["policy_id"]
                or policy.metadata.version != old["policy_version"]
            ):
                continue
            # Unreadable neighbors must not block an approval. The evidence of
            # the approved files still has to match exactly.
            for finding in evaluate(policy, global_mode=self.config.agent.mode, errors=[]):
                if (
                    finding.finding_id == finding_id
                    and finding.mode == "approval"
                    and finding.proposed_actions
                    and old["evidence"] == [i.model_dump(mode="json") for i in finding.evidence]
                    and old["proposed_actions"]
                    == [a.model_dump(by_alias=True) for a in finding.proposed_actions]
                ):
                    return self.quarantine([finding], [policy])
        raise ResponseError("finding, evidence or policy changed; scan again")

    def quarantine(
        self, findings: list[Finding], policies: list[PolicyTemplate], *, partial: bool = False
    ) -> Iterator[str]:
        """Isolate matched files, yielding IDs and collecting per-file failures in errors.

        An approval covers a whole finding, so refusals and limits are checked before any
        move. Automatic containment is partial: extra or unmovable files must not shield
        the rest, so it moves what it can up to each limit.
        """
        rules = {(p.metadata.id, r.id): r for p in policies for r in p.rules}
        agent_limit = self.config.containment.maxActionsPerRun
        targets = {}
        refused = set()
        for finding in findings:
            key = finding.policy_id, finding.rule_id
            rule = rules[key]
            if finding.mode not in {"approval", "enforce"} or not finding.proposed_actions:
                raise ResponseError("finding does not request containment")
            if not partial and len(finding.evidence) > rule.safety.maxActionsPerRun:
                raise ResponseError(f"{rule.id}: exceeds maxActionsPerRun")
            for fact in finding.evidence:
                path = Path(fact.path)
                try:
                    self._check_path(path, rule.safety.protectedPaths)
                    if not fact.sha256 or fact.type != "file":
                        raise ResponseError(f"no regular file digest: {path}")
                except ResponseError as exc:
                    if not partial:
                        raise
                    # One rule's protection wins over any other rule's match.
                    refused.add(path)
                    self.errors.append(str(exc))
                    continue
                targets.setdefault(path, (key, finding.finding_id, fact.sha256))
        if not partial and len(targets) > agent_limit:
            raise ResponseError("exceeds agent maxActionsPerRun")
        moved = Counter()
        deferred = 0
        with self._vault() as vault:
            for path, (key, finding_id, digest) in targets.items():
                if path in refused:
                    continue
                if moved.total() >= agent_limit or moved[key] >= rules[key].safety.maxActionsPerRun:
                    deferred += 1
                    continue
                try:
                    with _directory(path.parent) as parent:
                        _require_single_file(parent, path.name)
                        item_id = self.store.begin_quarantine(finding_id, str(path), digest)
                        try:
                            _isolate(parent, path.name, vault, item_id, digest)
                        except (ResponseError, OSError) as exc:
                            self.store.transition_quarantine(
                                item_id, "moving", "failed", error=str(exc)
                            )
                            raise
                except (ResponseError, OSError) as exc:
                    self.errors.append(f"{path}: {exc}")
                    continue
                self.store.transition_quarantine(item_id, "moving", "quarantined")
                moved[key] += 1
                yield item_id
        if deferred:
            self.errors.append(
                f"maxActionsPerRun reached; {deferred} file(s) left for a later scan"
            )

    def recover(
        self, item_id: str, *, source: Path | None = None, sha256: str | None = None
    ) -> Path:
        if not re.fullmatch(r"Q-[0-9a-f]{32}", item_id):
            raise ResponseError("invalid quarantine ID")
        item = self.store.get_quarantine(item_id)
        path = Path(item["path"])
        self._check_path(path, [])
        if source is not None and (
            not re.fullmatch(r"[0-9a-f]{64}", sha256 or "") or sha256 == item["sha256"]
        ):
            raise ResponseError("provide a different, trusted SHA-256 digest for repair")
        pending, done = (
            ("repairing", "repaired") if source is not None else ("restoring", "restored")
        )
        with self._vault() as vault, _directory(path.parent) as parent:
            self.store.transition_quarantine(item_id, "quarantined", pending, repair_sha256=sha256)
            try:
                _verify(vault, item_id, item["sha256"])
                if source is None:
                    _move(vault, item_id, parent, path.name)
                else:
                    _replace(vault, parent, path.name, source, sha256)
            except (OSError, ResponseError) as exc:
                self.store.transition_quarantine(item_id, pending, "quarantined", error=str(exc))
                raise
            self.store.transition_quarantine(item_id, pending, done, repair_sha256=sha256)
        return path
