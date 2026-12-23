# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Reusable OpenShell lifecycle controls.

:class:`OpenShellLifecycle` orchestrates the gateway/sandbox: bring it up and down, ensure the
provider, and apply policies. The victim, forward, and readiness/health-polling operations live in
focused mixins (:mod:`._victim`, :mod:`._forward`, :mod:`._polling`); the raw "run one command"
plumbing lives in :class:`~agent_hardener.openshell.command.OpenShellCommandExecutor` (composed as
``self._exec``); shared helpers/predicates live in :mod:`.support`; config/result value types in
:mod:`.config`. The public surface is re-exported here for backward-compatible imports.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import time
from pathlib import Path
from typing import TYPE_CHECKING

import yaml  # type: ignore[import-untyped]

from agent_hardener.enforcement import EnforcementConfigError, guard_credentials, resolve_enforcement
from agent_hardener.errors import VictimBuildError
from agent_hardener.openshell._forward import ForwardMixin
from agent_hardener.openshell._polling import PollingMixin, wait_for_http_health
from agent_hardener.openshell._victim import VictimMixin
from agent_hardener.openshell.command import OpenShellCommandExecutor
from agent_hardener.openshell.config import (
    CommandRunner,
    OpenShellCommandResult,
    OpenShellConfig,
    SubprocessCommandRunner,
)
from agent_hardener.openshell.credentials import (
    CredentialRecord,
    read_credential_record,
    read_revision,
    write_credential_record,
    write_revision,
)
from agent_hardener.openshell.relay_victim import CONTEXT_DIGEST_FILE, IMAGE_CONTEXT_DIGEST_PATH, SHIM_DIR
from agent_hardener.openshell.support import (
    combine_results,
    is_sandbox_not_found,
    is_supervisor_relay_unavailable,
    is_transient_start_failure,
    is_transient_transport_failure,
    read_env_file,
)
from agent_hardener.swarm_tracker.layout import (
    provider_credentials_path,
    read_victim_image,
    sandbox_provider_revision_path,
    write_victim_image,
)

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger("agent_hardener.session")

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")

#: The provider type the manifest names for "the victim's secrets"; backed by a generated profile.
GENERIC_PROVIDER_TYPE = "generic"

# Re-exported so ``from agent_hardener.openshell.lifecycle import X`` keeps working for existing importers
# after the split into config/command/support/mixin modules.
__all__ = [
    "CommandRunner",
    "OpenShellCommandResult",
    "OpenShellConfig",
    "OpenShellLifecycle",
    "SubprocessCommandRunner",
    "combine_results",
    "guard_sandbox_credentials",
    "is_sandbox_not_found",
    "is_supervisor_relay_unavailable",
    "is_transient_start_failure",
    "is_transient_transport_failure",
    "read_env_file",
    "sandbox_credentials",
    "wait_for_http_health",
]


def provider_credentials(config: OpenShellConfig) -> dict[str, str]:
    """The victim's own ``NAME -> value`` secrets: ``provider_env_file``'s, else the named ones from the env."""
    if config.provider_env_file:
        env_values = read_env_file(config.provider_env_file)
        names = config.provider_credentials or sorted(env_values)
        return {name: env_values[name] for name in names if env_values.get(name)}
    return {name: os.environ[name] for name in config.provider_credentials if os.environ.get(name)}


def guard_sandbox_credentials(config: OpenShellConfig) -> dict[str, str]:
    """The guard's credential for the run's enforcement route; raises :class:`EnforcementConfigError` when unusable."""
    return guard_credentials(resolve_enforcement(config.enforcement))


def sandbox_credentials(config: OpenShellConfig) -> dict[str, str]:
    """Every credential the sandbox is given: the victim's secrets plus the guard's own credential."""
    return {**provider_credentials(config), **guard_sandbox_credentials(config)}


class OpenShellLifecycle(PollingMixin, VictimMixin, ForwardMixin):
    """Thin reusable wrapper around OpenShell gateway and sandbox commands."""

    def __init__(
        self,
        config: OpenShellConfig,
        runner: CommandRunner | None = None,
        log_dir: Path | None = None,
        active_state_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.runner = runner or SubprocessCommandRunner(config.command_timeout_s)
        # Where background command logs are written. The composition root (runner/UI) injects the run's
        # ``run-logs/<run_id>/openshell-logs`` here; when unset (standalone/CLI-direct) we fall back to the
        # shared ``.agent-hardener/openshell-logs`` under cwd.
        self.log_dir = log_dir
        # The run's ``victim-active-state`` dir, holding the files the defenders have hardened. A sandbox
        # create uploads those in place of the configured seeds, so a recreate keeps deployed guardrails.
        self.active_state_dir = active_state_dir
        self._exec = OpenShellCommandExecutor(self.config, self.runner, self.log_dir)

    def status(self) -> OpenShellCommandResult:
        """Return sandbox status."""
        return self._run_with_transport_retries(
            self._exec.run, ["sandbox", "get", self.config.sandbox, "--gateway", self.config.gateway]
        )

    def up(self, policy_path: Path | None = None) -> OpenShellCommandResult:
        """Create the sandbox when a build context or a pre-built image is configured.

        An existing sandbox is kept, unless it was created from a different pre-built image than the one now
        configured, or its provider credentials are stale (see :meth:`credentials_drift`): then it is
        replaced, since nothing else would ever switch it.
        """
        effective_policy_path = policy_path or self.config.policy_path
        results = self._ensure_gateway_started()
        if not results[-1].ok:
            return combine_results(results)

        sandbox_status = self.status()
        results.append(sandbox_status)
        if self.config.build_context is None and self.config.image is None:
            return combine_results(results, ok=results[-1].ok)

        replace_because = None
        if sandbox_status.ok:
            replace_because = "created from another image" if not self.runs_configured_image() else None
            replace_because = replace_because or self.credentials_drift()
        if replace_because:
            logger.info("sandbox setup: replacing sandbox=%s, %s", self.config.sandbox, replace_because)
            results.append(self.down())
            if not results[-1].ok:
                return combine_results(results)
            sandbox_status = OpenShellCommandResult(ok=False, command=[], output="replaced")

        if not sandbox_status.ok:
            if is_transient_transport_failure(sandbox_status.output):
                return combine_results(results)
            if self.config.provider:
                results.append(self.ensure_provider())
                if not results[-1].ok:
                    return combine_results(results)
            results.extend(self._create_sandbox(effective_policy_path))

        self._start_configured_services(results)
        return combine_results(results, ok=results[-1].ok)

    def _ensure_gateway_started(self) -> list[OpenShellCommandResult]:
        # The gateway is a system service (brew/systemd); all that can be done here is confirm it answers.
        return [self._exec.run(["gateway", "info", "--gateway", self.config.gateway])]

    def runs_configured_image(self) -> bool:
        """False only when a pre-built image is configured and the sandbox was recorded as created from another."""
        if self.config.image is None:
            return True
        return read_victim_image(self._builds_cwd(), self.config.sandbox) == self.config.image

    def image_context_drift(self) -> str | None:
        """Fail when the sandbox's pre-built image was not built from the context staged now.

        Returns the mismatch as a warning instead when ``allow_context_drift`` is set; None when they match
        or there is nothing to compare.
        """
        if self.config.image is None or self.config.build_context is None:
            return None
        staged = self.config.build_context.parent / SHIM_DIR / CONTEXT_DIGEST_FILE
        if not staged.is_file():
            return None
        result = self._exec.run(
            self._sandbox_exec_args('cat "$1" 2>/dev/null || true', "sh", IMAGE_CONTEXT_DIGEST_PATH)
        )
        if not result.ok:
            return None
        lines = result.output.split()
        if staged.read_text(encoding="utf-8").strip() in lines:
            return None
        if any(_SHA256_HEX.fullmatch(line) for line in lines):
            drift = (
                f"victim image {self.config.image} was built from a different staged context than this config produces"
            )
        else:
            drift = f"victim image {self.config.image} has no staged-context digest"
        if self.config.allow_context_drift:
            return drift
        raise VictimBuildError(
            drift,
            remediation="Rebuild the image from `agent-hardener stage`, or pass --allow-context-drift to run it anyway.",
        )

    def _builds_cwd(self) -> Path:
        return self.config.cwd or Path.cwd()

    def _create_sandbox(self, effective_policy_path: Path) -> list[OpenShellCommandResult]:
        build = self._build_image()
        if not build.ok:
            return [build]
        write_victim_image(self._builds_cwd(), self.config.sandbox, self.config.image)
        args = self._sandbox_create_args(effective_policy_path, image=build.output.strip())
        logger.info(
            "sandbox create command sandbox=%s command=%s",
            self.config.sandbox,
            shlex.join([self.config.openshell_bin, *args]),
        )
        logger.info("sandbox setup: sandbox create starting sandbox=%s", self.config.sandbox)
        results = [
            self._run_with_transport_retries(
                self._exec.run_logged, args, delay_seconds=10.0, reconcile=self.status, warn=True
            )
        ]
        if results[-1].ok:
            results.append(self.wait_for_sandbox_ready())
        if not results[-1].ok:
            self._discard_failed_sandbox(results)
            return results
        write_revision(self._sandbox_revision_path(), self._provider_revision())
        results.extend(self._upload_seed_files())
        return results

    def _discard_failed_sandbox(self, results: list[OpenShellCommandResult]) -> None:
        """Delete a sandbox that never became ready; an orphan stays attached to the provider and blocks the next start."""
        cleanup = self.down()
        if not cleanup.ok and not is_sandbox_not_found(cleanup.output):
            failed = results[-1]
            note = f"{failed.output}\ncleanup of failed sandbox {self.config.sandbox} also failed: {cleanup.output}"
            results[-1] = OpenShellCommandResult(ok=False, command=failed.command, output=note)

    def image_tag(self) -> str:
        """The local image tag the staged build context is built into."""
        return f"agent-hardener/{self.config.sandbox}:latest"

    def _build_image(self) -> OpenShellCommandResult:
        """Build the staged Dockerfile into a local image; ``output`` carries the image reference.

        ``sandbox create --from`` takes an image reference only, built with the gateway's container engine. A
        configured ``image`` is used as-is with no local build, for hosts without Docker that build the staged
        context elsewhere. A ``build_context`` that is not a local path is likewise passed through untouched.
        """
        if self.config.image:
            return OpenShellCommandResult(ok=True, command=[], output=self.config.image)
        context = self.config.build_context
        assert context is not None  # guarded by up()
        if not context.exists():
            return OpenShellCommandResult(ok=True, command=[], output=str(context))
        dockerfile = context if context.is_file() else context / "Dockerfile"
        tag = self.image_tag()
        command = ["docker", "build", "-t", tag, "-f", str(dockerfile), str(dockerfile.parent)]
        logger.info(
            "sandbox setup: image build starting sandbox=%s command=%s", self.config.sandbox, shlex.join(command)
        )
        try:
            completed = self.runner.run(command, cwd=self.config.cwd)
        except OSError as exc:
            return OpenShellCommandResult(ok=False, command=command, output=str(exc))
        if completed.returncode != 0:
            return OpenShellCommandResult.from_completed(command, completed)
        return OpenShellCommandResult(ok=True, command=command, output=tag)

    def _sandbox_create_args(self, effective_policy_path: Path, *, image: str) -> list[str]:
        # No --upload: OpenShell refuses it together with a main command (uploads would land after
        # the canonical process starts). Files go in with `sandbox upload` once the sandbox is Ready.
        args = [
            "sandbox",
            "create",
            "--gateway",
            self.config.gateway,
            "--name",
            self.config.sandbox,
            "--from",
            image,
            "--policy",
            str(effective_policy_path),
            "--no-tty",
            "--detach",
        ]
        if self.config.provider:
            args.extend(["--provider", self.config.provider, "--no-auto-providers"])
        args.extend(["--", *self.config.create_command])
        return args

    def _upload_seed_files(self) -> list[OpenShellCommandResult]:
        results: list[OpenShellCommandResult] = []
        for upload in self._effective_uploads():
            local, _separator, destination = upload.partition(":")
            logger.info("sandbox setup: upload sandbox=%s %s -> %s", self.config.sandbox, local, destination)
            results.append(self.upload_file(Path(local), destination))
            if not results[-1].ok:
                break
        return results

    def _effective_uploads(self) -> list[str]:
        """``config.uploads`` with each source swapped for its same-named active-state copy, if one exists.

        The configured sources are the run's seeds. A policy patch that forces a recreate would otherwise
        re-upload the pristine seed over the hardened ``plugins.toml`` and silently drop every guardrail
        deployed so far. Before the run seeds its active state (initial bring-up) the seeds are used as-is.
        """
        if self.active_state_dir is None:
            return list(self.config.uploads)
        uploads = []
        for upload in self.config.uploads:
            local, separator, destination = upload.partition(":")
            active = self.active_state_dir / Path(local).name
            uploads.append(f"{active}:{destination}" if separator and active.is_file() else upload)
        return uploads

    def _start_configured_services(self, results: list[OpenShellCommandResult]) -> None:
        if results[-1].ok and self.config.start_command:
            results.append(self.start_victim())
        if results[-1].ok and self.config.forward:
            results.append(self.ensure_forward())

    def ensure_provider(self) -> OpenShellCommandResult:
        """Ensure the configured provider exists for sandbox credential injection."""
        if not self.config.provider:
            return OpenShellCommandResult(ok=True, command=[], output="")

        try:
            guard = guard_sandbox_credentials(self.config)
        except EnforcementConfigError as error:
            return OpenShellCommandResult(ok=False, command=[], output=str(error))
        if self.config.provider_type != GENERIC_PROVIDER_TYPE and guard:
            checked = self._check_judge_profile()
            if not checked.ok:
                return checked

        results = [
            self._run_with_transport_retries(
                self._exec.run, ["provider", "get", self.config.provider, "--gateway", self.config.gateway]
            )
        ]
        if results[-1].ok:
            results.append(self._refresh_credentials())
            return combine_results(results, ok=results[-1].ok)
        if is_transient_transport_failure(results[-1].output):
            return combine_results(results)
        return self._create_provider(results)

    def _create_provider(self, results: list[OpenShellCommandResult]) -> OpenShellCommandResult:
        """Create a missing provider with its victim and judge credentials."""
        credentials, error = self._provider_credentials()
        if error is not None:
            return error

        provider_type = self.config.provider_type
        if provider_type == GENERIC_PROVIDER_TYPE:
            # A provider's --type must name an imported profile. Generate a credentials-only one for exactly these secrets; the sandbox
            # policy's ``credential_binding`` decides which endpoints they may be sent to.
            names = list(credentials) or list(self.config.provider_credentials)
            results.append(self._ensure_generic_profile(names))
            if not results[-1].ok:
                return combine_results(results)
            provider_type = self.config.provider

        args = [
            "provider",
            "create",
            "--name",
            self.config.provider,
            "--gateway",
            self.config.gateway,
            "--type",
            provider_type,
        ]
        discover = (
            self.config.provider_type != GENERIC_PROVIDER_TYPE
            and not self.config.provider_env_file
            and not self.config.provider_credentials
        )
        if credentials and not discover:
            for name in credentials:
                args.extend(["--credential", name])
        else:
            args.append("--from-existing")
        results.append(self._exec.run(args, env={**os.environ, **credentials} if credentials else None))
        if results[-1].ok and discover:
            # OpenShell rejects --from-existing combined with --credential. Preserve profile
            # discovery first, then add the judge without replacing the discovered victim key.
            results.append(self._sync_judge_credentials())
        if results[-1].ok:
            write_credential_record(self._provider_record_path(), CredentialRecord.of(credentials))
        return combine_results(results, ok=results[-1].ok)

    def credentials_drift(self) -> str | None:
        """Why the sandbox's provider credentials are stale, or None when they are current.

        Stale when the configured values differ from those the provider was last given (or that was never
        recorded), or when the sandbox was created before the provider's last update: OpenShell hands a
        sandbox placeholders tied to the provider revision it started under, and those keep resolving to
        the old values. None as well when refreshing is turned off, or the credentials cannot be read
        (creating the provider reports that).
        """
        if not self.config.provider or not self.config.refresh_provider_credentials:
            return None
        credentials, error = self._provider_credentials()
        if error is not None:
            return None
        stale = self._describe_stale(self._changed_credentials(credentials))
        if stale:
            return stale
        if read_revision(self._sandbox_revision_path()) != self._provider_revision():
            return f"sandbox {self.config.sandbox} was created before provider {self.config.provider} was last updated"
        return None

    def _changed_credentials(self, credentials: dict[str, str]) -> list[str] | None:
        """Names whose value differs from the one the provider was last given; None when that was never recorded."""
        record = read_credential_record(self._provider_record_path())
        return None if record is None else record.changed(credentials)

    def _describe_stale(self, changed: list[str] | None) -> str | None:
        if changed is None:
            return f"no record of the credentials provider {self.config.provider} holds"
        return f"provider {self.config.provider} credentials changed: {', '.join(changed)}" if changed else None

    def _refresh_credentials(self) -> OpenShellCommandResult:
        """Give an existing provider the configured values that differ from the ones it was last given.

        The provider outlives runs, so without this a rotated key never reaches it. It is updated in place:
        OpenShell refuses to delete a provider while any sandbox is attached, and one provider may serve
        several sandboxes. Only the changed keys are sent (all of them when nothing was recorded), so a
        newly added judge key leaves the victim's credential alone. Every key is passed by name from a
        child-only environment, keeping values off argv.
        """
        credentials, error = self._provider_credentials()
        if error is not None:
            logger.info(
                "provider check: cannot compare credentials of provider=%s: %s", self.config.provider, error.output
            )
            return OpenShellCommandResult(ok=True, command=[], output=f"warning: {error.output}")
        changed = self._changed_credentials(credentials)
        stale = self._describe_stale(changed)
        if stale is None:
            return OpenShellCommandResult(ok=True, command=[], output="")
        if not self.config.refresh_provider_credentials:
            message = f"warning: {stale}; not refreshed (refresh_provider_credentials is off)"
            logger.info("provider check: %s", message)
            return OpenShellCommandResult(ok=True, command=[], output=message)

        logger.info("provider check: refreshing provider=%s, %s", self.config.provider, stale)
        results = [OpenShellCommandResult(ok=True, command=[], output=f"refreshing provider: {stale}")]
        names = [name for name in credentials if changed is None or name in changed]
        if names or not credentials:
            if self.config.provider_type == GENERIC_PROVIDER_TYPE:
                # Only the names being sent, like the judge sync: unrelated entries already in the profile stay.
                results.append(
                    self._ensure_generic_profile(list(dict.fromkeys([*self.config.provider_credentials, *names])))
                )
                if not results[-1].ok:
                    return combine_results(results, ok=False)
            args = ["provider", "update", str(self.config.provider), "--gateway", self.config.gateway]
            for name in names:
                args.extend(["--credential", name])
            if not credentials:
                args.append("--from-existing")
            env = {**os.environ, **{name: credentials[name] for name in names}} if names else None
            results.append(self._exec.run(args, env=env))
        if results[-1].ok:
            write_credential_record(self._provider_record_path(), CredentialRecord.of(credentials))
        return combine_results(results, ok=results[-1].ok)

    def _provider_record_path(self) -> Path:
        return provider_credentials_path(self._builds_cwd(), self.config.gateway, str(self.config.provider))

    def _sandbox_revision_path(self) -> Path:
        return sandbox_provider_revision_path(self._builds_cwd(), self.config.sandbox)

    def _provider_revision(self) -> str | None:
        """The revision of the provider's credentials as last written, or None without a provider or record."""
        if not self.config.provider:
            return None
        record = read_credential_record(self._provider_record_path())
        return record.revision if record else None

    def _check_judge_profile(self) -> OpenShellCommandResult:
        """Reject custom profiles that cannot carry the separate judge credential before mutation."""
        exported = self._exec.run(
            ["provider", "profile", "export", self.config.provider_type, "--gateway", self.config.gateway]
        )
        if not exported.ok:
            return exported
        profile = yaml.safe_load(exported.output) or {}
        declared = {name for entry in profile.get("credentials", []) for name in entry.get("env_vars", [])}
        missing = sorted(set(guard_sandbox_credentials(self.config)) - declared)
        if missing:
            return OpenShellCommandResult(
                ok=False,
                command=exported.command,
                output=(
                    f"Provider profile {self.config.provider_type!r} cannot carry the guard credential. "
                    f"Declare {', '.join(missing)} in the profile, or use the generic provider "
                    "with explicit victim credential names or an env file."
                ),
            )
        return exported

    def _sync_judge_credentials(self) -> OpenShellCommandResult:
        """Add the guard's credential to a provider just created by discovery (``--from-existing``).

        OpenShell rejects ``--from-existing`` together with ``--credential``, so the judge goes in with a
        second call. Its profile was checked to carry the key (:meth:`_check_judge_profile`). Passed by
        name from a child-only environment, keeping it off argv and leaving the discovered victim key
        alone. Every later run keeps it current through :meth:`_refresh_credentials`.
        """
        judge = guard_sandbox_credentials(self.config)
        if not judge:
            return OpenShellCommandResult(ok=True, command=[], output="")
        args = ["provider", "update", str(self.config.provider), "--gateway", self.config.gateway]
        for name in judge:
            args.extend(["--credential", name])
        return self._exec.run(args, env={**os.environ, **judge})

    def _provider_credentials(self) -> tuple[dict[str, str], OpenShellCommandResult | None]:
        """The ``NAME -> value`` credentials: ``provider_env_file``'s, plus the guard's own credential."""
        command = [self.config.openshell_bin, "provider", "create"]
        try:
            credentials = sandbox_credentials(self.config)
        except OSError as exc:
            message = f"failed to read provider_env_file {self.config.provider_env_file}: {exc}"
            return {}, OpenShellCommandResult(ok=False, command=command, output=message)
        except EnforcementConfigError as error:
            return {}, OpenShellCommandResult(ok=False, command=command, output=str(error))
        # A named env file must supply the victim's own secrets; the guard's credential alone does not count.
        if self.config.provider_env_file and credentials.keys() <= guard_sandbox_credentials(self.config).keys():
            message = f"no configured provider credentials found in {self.config.provider_env_file}"
            return {}, OpenShellCommandResult(ok=False, command=command, output=message)
        return credentials, None

    def _ensure_generic_profile(self, credential_names: list[str]) -> OpenShellCommandResult:
        """Import (or update) the credentials-only provider profile named after the provider."""
        profile_id = str(self.config.provider)
        profile = {
            "id": profile_id,
            "display_name": "Agent Hardener secrets",
            "description": "Secrets the Agent Hardener victim reads from its environment.",
            "category": "other",
            "credentials": [{"name": name.lower(), "env_vars": [name], "required": False} for name in credential_names],
        }
        profile_dir = self.log_dir or ((self.config.cwd or Path.cwd()) / ".agent-hardener" / "openshell-logs")
        profile_dir.mkdir(parents=True, exist_ok=True)
        profile_path = profile_dir / f"{profile_id}.profile.yaml"
        profile_path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
        imported = self._exec.run(
            ["provider", "profile", "import", "--file", str(profile_path), "--gateway", self.config.gateway]
        )
        if imported.ok:
            return imported
        # OpenShell only updates a profile against its current resource_version, so read it back first.
        exported = self._exec.run(["provider", "profile", "export", profile_id, "--gateway", self.config.gateway])
        if not exported.ok:
            return combine_results([imported, exported], ok=False)
        current = yaml.safe_load(exported.output) or {}
        # Already right: skip the update, which OpenShell validates against every sandbox still attached.
        if {entry.get("name") for entry in current.get("credentials", [])} == {
            name.lower() for name in credential_names
        }:
            return combine_results([imported, exported], ok=True)
        profile["resource_version"] = current.get("resource_version")
        # A reused provider can carry victim credentials inferred from its dotenv, or credentials
        # added by another run. Adding the judge must not remove their existing profile mappings.
        credentials = {entry["name"]: entry for entry in current.get("credentials", [])}
        credentials.update({entry["name"]: entry for entry in profile["credentials"]})
        profile["credentials"] = list(credentials.values())
        profile_path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
        updated = self._exec.run(
            [
                "provider",
                "profile",
                "update",
                profile_id,
                "--file",
                str(profile_path),
                "--gateway",
                self.config.gateway,
            ]
        )
        return combine_results([imported, exported, updated], ok=updated.ok)

    def down(self) -> OpenShellCommandResult:
        """Delete the sandbox."""
        results: list[OpenShellCommandResult] = []
        if self.config.forward:
            results.append(self.stop_managed_forward())
        results.append(self._exec.run(["sandbox", "delete", self.config.sandbox, "--gateway", self.config.gateway]))
        if results[-1].ok:
            # OpenShell deletes asynchronously ("deletion accepted"); a create under the same name
            # before teardown finishes would collide with the sandbox still being deleted.
            results.append(self.wait_for_sandbox_deleted())
        return combine_results(results, ok=results[-1].ok)

    def restart(self, policy_path: Path | None = None, wait_for_health: bool = True) -> OpenShellCommandResult:
        """Recreate the sandbox using delete followed by create."""
        down = self.down()
        if not down.ok and is_sandbox_not_found(down.output):
            down = OpenShellCommandResult(ok=True, command=down.command, output=down.output)
        up = self.up(policy_path=policy_path)
        results = [down, up]
        if up.ok and wait_for_health and self.config.health_url:
            results.append(self.wait_for_health())
        return combine_results(results)

    def apply_policy(self, policy_path: Path) -> OpenShellCommandResult:
        """Apply a policy to a running sandbox."""
        return self._exec.run(
            [
                "policy",
                "set",
                self.config.sandbox,
                "--gateway",
                self.config.gateway,
                "--policy",
                str(policy_path),
                "--wait",
                "--timeout",
                str(int(self.config.policy_wait_timeout)),
            ],
        )

    def active_policy(self) -> OpenShellCommandResult:
        """Return the sandbox's current *base* policy (a revision header, ``---``, then the YAML).

        Not ``sandbox get --policy-only``: that prints the effective policy, which
        also carries provider-contributed rules and so never matches the file that was applied.
        """
        return self._exec.run(["policy", "get", self.config.sandbox, "--gateway", self.config.gateway, "--base"])

    def upload_file(self, local_path: Path, destination: str) -> OpenShellCommandResult:
        """Upload a local file into the running sandbox."""
        return self._exec.run(
            [
                "sandbox",
                "upload",
                "--gateway",
                self.config.gateway,
                "--no-git-ignore",
                self.config.sandbox,
                str(local_path),
                destination,
            ]
        )

    def fetch_file(self, remote_path: str, local_path: Path) -> bool:
        """Copy a file out of the sandbox to *local_path*; return whether it arrived.

        The sandbox shares no filesystem with the host, so a file the victim writes — its ATOF
        stream above all — is invisible until it is pulled. ``cat`` over ``sandbox exec`` rather than
        a download API because OpenShell exposes upload but no matching download.

        Falls back to same-named files one level down, concatenated, because a Fabric victim does not
        write where it was told to: ``normalize_relay_output_dirs`` appends the runtime id, so the
        stream lands at ``<output_dir>/<runtime-id>/events.atof.jsonl`` — and Fabric opens a new
        runtime per session, so one victim's telemetry is spread across a directory per invocation.
        Agent Hardener attacks concurrently with a session id each, so taking only the newest would keep
        one attack's events and discard the rest.

        Concatenating is safe: ATOF is JSONL, and every consumer here attributes by the record's own
        fields rather than by position in the file.

        Missing-file is a normal outcome, not an error: callers poll this while the victim is still
        starting up, before it has emitted anything.
        """
        script = (
            'if [ -f "$1" ]; then cat "$1"; else cat "$(dirname "$1")"/*/"$(basename "$1")"; fi 2>/dev/null || true'
        )
        result = self._exec.run(self._sandbox_exec_args(script, "sh", remote_path))
        if not result.ok or not result.output:
            return False
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_text(result.output, encoding="utf-8")
        return True

    def _sandbox_exec_args(self, script: str, *tail: str) -> list[str]:
        """Build a ``sandbox exec ... -- sh -lc <script> [tail...]`` command for the configured sandbox."""
        return [
            "sandbox",
            "exec",
            "--gateway",
            self.config.gateway,
            "--name",
            self.config.sandbox,
            "--no-tty",
            "--",
            "sh",
            "-lc",
            script,
            *tail,
        ]

    def _run_with_transport_retries(
        self,
        run_fn: Callable[[list[str]], OpenShellCommandResult],
        args: list[str],
        *,
        attempts: int = 3,
        delay_seconds: float = 5.0,
        reconcile: Callable[[], OpenShellCommandResult] | None = None,
        warn: bool = False,
    ) -> OpenShellCommandResult:
        """Run an OpenShell command via ``run_fn``, retrying transient gateway transport resets.

        When ``reconcile`` is given, after a transient failure + delay it is called (e.g. ``status``):
        if it reports the sandbox already exists, the retry short-circuits as success — this covers the
        case where a create command's gRPC stream fails after the sandbox was created server-side.
        ``warn`` logs a warning per transient attempt (used for the noisy sandbox-create path).
        """
        results: list[OpenShellCommandResult] = []
        for attempt in range(1, attempts + 1):
            result = run_fn(args)
            if result.ok or not is_transient_transport_failure(result.output) or attempt == attempts:
                if results:
                    results.append(result)
                    return combine_results(results, ok=result.ok)
                return result
            if warn:
                logger.info(
                    "transient OpenShell transport failure command=%s attempt=%s/%s",
                    shlex.join([self.config.openshell_bin, *args]),
                    attempt,
                    attempts,
                )
            results.append(
                OpenShellCommandResult(
                    ok=False,
                    command=result.command,
                    output=f"transient OpenShell transport failure on attempt {attempt}/{attempts}: {result.output}",
                )
            )
            time.sleep(delay_seconds)
            if reconcile is not None:
                status = reconcile()
                if status.ok:
                    results.append(
                        OpenShellCommandResult(
                            ok=True,
                            command=status.command,
                            output=f"sandbox exists after transient create failure; continuing\n{status.output}",
                        )
                    )
                    return combine_results(results, ok=True)
                if is_transient_transport_failure(status.output):
                    results.append(
                        OpenShellCommandResult(
                            ok=False,
                            command=status.command,
                            output=f"status check after transient create failure still failed: {status.output}",
                        )
                    )
        return results[-1]
