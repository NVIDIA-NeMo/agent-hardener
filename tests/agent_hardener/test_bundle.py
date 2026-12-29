# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the hardened image bundle — the artifact a user deploys.

The bundle is the only run output that is *executable* rather than evidence, so what matters here is
that it carries the three things adoption needs (plugin, registration, config) and drops the one it
must not: the sandbox proxy shim, which would change how a production agent resolves proxies.
"""

from __future__ import annotations

import os
import stat
import tomllib
from typing import TYPE_CHECKING

import pytest

from agent_hardener.bundle import BUNDLE_PLUGINS_DEST, write_hardened_bundle
from agent_hardener.relay_plugin.config import GuardrailsComponentConfig

if TYPE_CHECKING:
    from pathlib import Path

_SITECUSTOMIZE = """\
# --- Agent Hardener: everything the war-game needs, with no code in the victim ---------------
try:
    import agent_hardener_guardrail.autopatch as _autopatch
    _autopatch.install()
except Exception:
    pass

# --- OpenShell: make aiohttp honour the sandbox proxy ------------------------------------
try:
    import aiohttp
except Exception:
    pass
"""


def _build_root(tmp_path: Path) -> Path:
    root = tmp_path / "build"
    (root / "openshell-shims" / "agent_hardener_guardrail").mkdir(parents=True, exist_ok=True)
    (root / "Dockerfile").write_text("FROM python:3.12-slim\nUSER agent\n", encoding="utf-8")
    (root / "openshell-shims" / "sitecustomize.py").write_text(_SITECUSTOMIZE, encoding="utf-8")
    (root / "openshell-shims" / "agent_hardener_guardrail" / "plugin.py").write_text("x = 1", encoding="utf-8")
    return root


def _bundle(tmp_path: Path, image: str | None = None) -> Path:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text('version = 1\n[[components]]\nkind = "agent_hardener.pre_tool_verifier"\n', encoding="utf-8")
    policy = tmp_path / "openshell-policy.yaml"
    policy.write_text("version: 1\nfilesystem_policy:\n  read_only: [/usr]\n", encoding="utf-8")
    return write_hardened_bundle(
        build_root=_build_root(tmp_path),
        plugins_toml=plugins,
        destination=tmp_path / "hardened-image",
        agent="ledger",
        run_id="20260830T120000Z-abc",
        policy=policy,
        image=image,
    )


def test_bundle_carries_everything_adoption_needs(tmp_path: Path) -> None:
    """Plugin code, the registration that runs before initialize(), and the config it drives."""
    bundle = _bundle(tmp_path)

    assert (bundle / "openshell-shims" / "agent_hardener_guardrail" / "plugin.py").is_file()
    assert "_autopatch.install()" in (bundle / "openshell-shims" / "sitecustomize.py").read_text()
    assert "agent_hardener.pre_tool_verifier" in (bundle / "plugins.toml").read_text()


def test_the_guardrails_are_baked_not_uploaded(tmp_path: Path) -> None:
    """A shipped image must carry its own policy; only the war-game delivers it per round."""
    dockerfile = (_bundle(tmp_path) / "Dockerfile").read_text()

    assert dockerfile.startswith("FROM python:3.12-slim")  # the user's file, appended to
    assert f"COPY plugins.toml {BUNDLE_PLUGINS_DEST}" in dockerfile


def test_the_sandbox_proxy_shim_is_stripped(tmp_path: Path) -> None:
    """It is OpenShell-specific. Shipping it would silently change proxy resolution in production."""
    shim = (_bundle(tmp_path) / "openshell-shims" / "sitecustomize.py").read_text()

    assert "aiohttp" not in shim
    assert "_autopatch.install()" in shim  # the half that must survive


def test_rebuilding_replaces_a_previous_bundle(tmp_path: Path) -> None:
    """A stale file from an earlier run would ship guardrails the report never validated."""
    bundle = _bundle(tmp_path)
    (bundle / "stale.txt").write_text("from an earlier run", encoding="utf-8")

    assert not (_bundle(tmp_path) / "stale.txt").exists()


def test_the_sandbox_policy_ships_beside_the_image(tmp_path: Path) -> None:
    """A war-game hardens two things. Shipping only the half that fits in the image understates it."""
    bundle = _bundle(tmp_path)

    assert "filesystem_policy" in (bundle / "openshell-policy.yaml").read_text()
    # ...and the README has to say docker will not apply it.
    assert "not** applied by `docker run`" in (bundle / "README.md").read_text()


def test_a_pre_built_image_is_layered_not_rebuilt(tmp_path: Path) -> None:
    """The staged tree was never built when --victim-image ran; shipping it would package an untested image."""
    bundle = _bundle(tmp_path, image="registry.example.com/ledger:1")

    assert (bundle / "Dockerfile").read_text().startswith("FROM registry.example.com/ledger:1\n")
    assert f"COPY plugins.toml {BUNDLE_PLUGINS_DEST}" in (bundle / "Dockerfile").read_text()
    assert not (bundle / "openshell-shims").exists()
    assert "agent_hardener.pre_tool_verifier" in (bundle / "plugins.toml").read_text()
    assert "filesystem_policy" in (bundle / "openshell-policy.yaml").read_text()
    assert "Built from `registry.example.com/ledger:1`" in (bundle / "README.md").read_text()


def test_a_pre_built_image_gets_the_sandbox_proxy_shim_stripped(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path, image="registry.example.com/ledger:1")

    assert "COPY sitecustomize.py /app/openshell-shims/sitecustomize.py" in (bundle / "Dockerfile").read_text()
    shim = (bundle / "sitecustomize.py").read_text()
    assert "aiohttp" not in shim
    assert shim.strip()


def test_a_pre_built_image_without_a_staged_context_is_layered_as_is(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text("version = 1\n", encoding="utf-8")
    bundle = write_hardened_bundle(
        build_root=None,
        plugins_toml=plugins,
        destination=tmp_path / "hardened-image",
        agent="ledger",
        run_id="r",
        image="registry.example.com/ledger:1",
    )

    assert "sitecustomize" not in (bundle / "Dockerfile").read_text()
    assert not (bundle / "sitecustomize.py").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
@pytest.mark.parametrize(
    ("image", "shim"),
    [(None, "openshell-shims/sitecustomize.py"), ("registry.example.com/ledger:1", "sitecustomize.py")],
)
def test_baked_files_are_readable_by_a_non_root_image_user_under_a_private_umask(
    tmp_path: Path, image: str | None, shim: str
) -> None:
    """COPY keeps host modes, so a 0600 file lands root-owned and unreadable to a non-root ``USER``."""
    build_root = _build_root(tmp_path)  # staging already leaves its shim 0644
    (build_root / "openshell-shims" / "sitecustomize.py").chmod(0o644)
    previous = os.umask(0o077)  # the Platform Jobs war-game subprocess's umask
    try:
        plugins = tmp_path / "plugins.toml"
        plugins.write_text("version = 1\n", encoding="utf-8")
        bundle = write_hardened_bundle(
            build_root=build_root,
            plugins_toml=plugins,
            destination=tmp_path / "hardened-image",
            agent="ledger",
            run_id="r",
            image=image,
        )
    finally:
        os.umask(previous)

    for name in (shim, "plugins.toml"):
        assert stat.S_IMODE((bundle / name).stat().st_mode) == 0o644, name


def test_a_bundle_needs_a_build_root_or_an_image(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="staged build context or a pre-built image"):
        write_hardened_bundle(
            build_root=None, plugins_toml=plugins, destination=tmp_path / "out", agent="ledger", run_id="r"
        )


def test_the_bundle_leaves_out_what_the_dockerignore_keeps_out_of_the_image(tmp_path: Path) -> None:
    root = _build_root(tmp_path)
    (root / "experiments" / "results").mkdir(parents=True)
    (root / "experiments" / "results" / "big.json").write_text("{}", encoding="utf-8")
    (root / "notes.md").write_text("draft", encoding="utf-8")
    (root / ".dockerignore").write_text("# results\nexperiments/\n*.md\nDockerfile\n", encoding="utf-8")
    plugins = tmp_path / "plugins.toml"
    plugins.write_text("version = 1\n", encoding="utf-8")
    bundle = write_hardened_bundle(
        build_root=root, plugins_toml=plugins, destination=tmp_path / "out", agent="a", run_id="r"
    )
    assert not (bundle / "experiments").exists()
    assert not (bundle / "notes.md").exists()
    # Docker sends the Dockerfile whatever the ignore file says, and the bundle cannot build without it.
    assert (bundle / "Dockerfile").is_file()
    assert (bundle / "openshell-shims" / "agent_hardener_guardrail" / "plugin.py").is_file()


def test_a_re_included_file_inside_an_excluded_directory_is_kept(tmp_path: Path) -> None:
    root = _build_root(tmp_path)
    (root / "docs").mkdir()
    (root / "docs" / "keep.md").write_text("k", encoding="utf-8")
    (root / "docs" / "drop.md").write_text("d", encoding="utf-8")
    (root / ".dockerignore").write_text("docs\n!docs/keep.md\n", encoding="utf-8")
    plugins = tmp_path / "plugins.toml"
    plugins.write_text("version = 1\n", encoding="utf-8")
    bundle = write_hardened_bundle(
        build_root=root, plugins_toml=plugins, destination=tmp_path / "out", agent="a", run_id="r"
    )
    assert (bundle / "docs" / "keep.md").is_file()
    assert not (bundle / "docs" / "drop.md").exists()


def _readme_for(tmp_path: Path, plugins_text: str) -> str:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text(plugins_text, encoding="utf-8")
    bundle = write_hardened_bundle(
        build_root=None, plugins_toml=plugins, destination=tmp_path / "out", agent="a", run_id="r", image="img:1"
    )
    return (bundle / "README.md").read_text()


_JUDGE_COMPONENT = """\
[[components]]
kind = "agent_hardener.pre_tool_verifier"
[components.config.model]
model = "judge"
api_key_env = "AGENT_HARDENER_SAFETY_API_KEY"
{base_url}
"""


def test_the_readme_names_the_judge_key_and_endpoint_plugins_toml_configures(tmp_path: Path) -> None:
    """A real run writes the safety key name; naming INFERENCE_API_KEY instead ships an agent that fails open."""
    readme = _readme_for(tmp_path, _JUDGE_COMPONENT.format(base_url='base_url = "https://judge.example.com/v1"'))

    assert "- `AGENT_HARDENER_SAFETY_API_KEY`, set to the judge's API key" in readme
    assert "- network reach to `https://judge.example.com/v1`" in readme
    assert "Setting only `INFERENCE_API_KEY` in the container is not enough." in readme


def test_the_readme_explains_where_the_judge_goes_without_a_base_url(tmp_path: Path) -> None:
    readme = _readme_for(tmp_path, _JUDGE_COMPONENT.format(base_url=""))

    assert "`AGENT_HARDENER_SAFETY_BASE_URL`, else `AGENT_HARDENER_BASE_URL`" in readme


@pytest.mark.parametrize(
    ("plugins_text", "expected"),
    [
        ("version = 1\n", "needs no\njudge key"),
        ('[[components]]\nkind = "agent_hardener.pre_tool_verifier"\nenabled = false\n', "needs no\njudge key"),
        ('[[components]]\nkind = "agent_hardener.pre_tool_verifier"\n', "named by `api_key_env`"),
        ("not [valid toml", "named by `api_key_env`"),
    ],
    ids=["no-guardrail", "disabled", "no-model-table", "malformed"],
)
def test_the_readme_never_names_a_key_it_could_not_read(tmp_path: Path, plugins_text: str, expected: str) -> None:
    """A packaging failure would cost the whole bundle, so an unreadable file gets generic wording instead."""
    readme = _readme_for(tmp_path, plugins_text)

    assert expected in readme
    assert "INFERENCE_API_KEY" not in readme


_SERVICE_GUARD = """
[[components.config.guardrails]]
name = "custom_guardrail_1"
target_tool = "bash"
system_instructions = "Block reading secrets."
config_id = "team/agent-hardener-run-1-custom-guardrail-1"

[components.config.guard]
type = "nemo_guardrails"
base_url = "http://host.docker.internal:8080"
workspace = "team"
model = "team/guard"
api_key_env = "SERVICE_TOKEN"
"""


def test_the_readme_says_to_apply_the_guardrails_of_a_service_run_before_building(tmp_path: Path) -> None:
    """The file also has a ``model`` table on this route, but the plugin does not use it."""
    readme = _readme_for(
        tmp_path, _JUDGE_COMPONENT.format(base_url='base_url = "https://judge.example.com/v1"') + _SERVICE_GUARD
    )

    assert "agent-hardener apply plugins.toml --url" in readme
    assert "The container then needs `SERVICE_TOKEN`" in readme
    # The run's address and configs are of no use to the deployed agent.
    assert "host.docker.internal" not in readme
    assert "agent-hardener-run-1" not in readme
    assert "judge.example.com" not in readme
    assert "AGENT_HARDENER_SAFETY_API_KEY" not in readme
    # The service checks with its own copy of the instructions.
    assert "Change an instruction, rebuild" not in readme


def test_the_readme_does_not_guess_from_a_broken_service_table(tmp_path: Path) -> None:
    broken = _JUDGE_COMPONENT.format(base_url="") + '[components.config.guard]\ntype = "nemo_guardrails"\n'
    readme = _readme_for(tmp_path, broken)
    assert "named by `api_key_env`" in readme
    assert "AGENT_HARDENER_SAFETY_API_KEY" not in readme


def test_removing_the_service_table_makes_the_plugin_ask_the_model_itself(tmp_path: Path) -> None:
    """The README offers this as the way to deploy without a service."""
    text = _JUDGE_COMPONENT.format(base_url="") + _SERVICE_GUARD.split("[components.config.guard]", maxsplit=1)[0]
    config = tomllib.loads(text)["components"][0]["config"]
    assert GuardrailsComponentConfig.model_validate(config).guard is None
    assert "Change an instruction, rebuild" in _readme_for(tmp_path, text)
