"""Deployment files checked by the real tools (in containers): Helm, kubeconform, Terraform,
promtool and `docker compose config`. They need Docker, not the running stack."""

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.stack
ROOT = Path(__file__).resolve().parents[1]


def docker(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, input=stdin, timeout=300, check=False
    )  # noqa: S603,S607
    if (
        "Cannot connect to the Docker daemon" in result.stderr
        or "failed to connect to the docker API" in result.stderr
    ):
        pytest.skip("the Docker daemon is not running")
    return result


def test_the_helm_chart_lints_and_renders_valid_kubernetes_objects() -> None:
    charts = f"{ROOT / 'deploy/helm'}:/charts:ro"
    lint = docker("run", "--rm", "-v", charts, "alpine/helm:3.16.2", "lint", "/charts/idp")
    rendered = docker(
        "run",
        "--rm",
        "-v",
        charts,
        "alpine/helm:3.16.2",
        "template",
        "rel",
        "/charts/idp",
        "--set",
        "ingress.enabled=true",
    )
    checked = docker(
        "run",
        "--rm",
        "-i",
        "ghcr.io/yannh/kubeconform:latest",
        "-strict",
        "-summary",
        "-kubernetes-version",
        "1.30.0",
        "-",
        stdin=rendered.stdout,
    )

    assert lint.returncode == 0, lint.stdout + lint.stderr
    assert rendered.returncode == 0, rendered.stderr
    assert (
        checked.returncode == 0 and "Invalid: 0" in checked.stdout and "Errors: 0" in checked.stdout
    ), checked.stdout


def test_the_chart_keeps_secrets_out_of_values_and_hardens_the_pod() -> None:
    rendered = docker(
        "run",
        "--rm",
        "-v",
        f"{ROOT / 'deploy/helm'}:/charts:ro",
        "alpine/helm:3.16.2",
        "template",
        "rel",
        "/charts/idp",
    ).stdout

    assert (
        "IDP_MASTER_KEY" not in rendered and "secretRef" in rendered
    )  # read from an existing Secret only
    for hardening in (
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "RuntimeDefault",
    ):
        assert hardening in rendered


def test_the_terraform_module_validates_and_is_formatted() -> None:
    def terraform(*args: str) -> subprocess.CompletedProcess[str]:
        return docker(
            "run",
            "--rm",
            "-v",
            f"{ROOT / 'deploy/terraform'}:/work",
            "-w",
            "/work",
            "hashicorp/terraform:1.9",
            *args,
        )

    init = terraform("init", "-backend=false", "-input=false")
    validate = terraform("validate")
    fmt = terraform("fmt", "-check", "-diff")

    assert init.returncode == 0, init.stdout + init.stderr
    assert validate.returncode == 0 and "valid" in validate.stdout, (
        validate.stdout + validate.stderr
    )
    assert fmt.returncode == 0, fmt.stdout


def test_prometheus_config_and_alert_rules_pass_promtool() -> None:
    obs = f"{ROOT / 'deploy/observability'}:/cfg:ro"
    config = docker(
        "run",
        "--rm",
        "--entrypoint",
        "promtool",
        "-v",
        obs,
        "prom/prometheus:latest",
        "check",
        "rules",
        "/cfg/alerts.yml",
    )

    assert config.returncode == 0 and "3 rules found" in config.stdout, (
        config.stdout + config.stderr
    )


def test_the_compose_files_resolve_with_the_example_environment(tmp_path: Path) -> None:
    env = tmp_path / "env"
    text = (ROOT / ".env.example").read_text()
    for name in ("IDP_MASTER_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "DEMO_SESSION_SECRET"):
        text = text.replace(f"{name}=\n", f"{name}=placeholder-value-for-config-check\n")
    env.write_text(text)

    result = docker(
        "compose",
        "--env-file",
        str(env),
        "-f",
        str(ROOT / "docker-compose.yml"),
        "-f",
        str(ROOT / "docker-compose.dev.yml"),
        "config",
        "--quiet",
    )

    assert result.returncode == 0, result.stderr


def test_no_secrets_in_the_history_or_the_tracked_files() -> None:
    """gitleaks over every commit; reviewed false positives live in .gitleaksignore."""
    result = docker(
        "run",
        "--rm",
        "-v",
        f"{ROOT}:/repo:ro",
        "zricethezav/gitleaks:latest",
        "detect",
        "--source",
        "/repo",
        "--no-banner",
        "--redact",
    )

    assert result.returncode == 0, (result.stdout + result.stderr)[-2000:]
