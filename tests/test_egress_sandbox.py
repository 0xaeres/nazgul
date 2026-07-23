"""Egress firewall + sandbox safety tests (INV-1 runtime layer, exec isolation)."""

from __future__ import annotations

from nazgul.schemas import Scope, TargetConstraint
from nazgul.tools.egress import EgressGuard
from nazgul.tools.sandbox import DEFAULT_SANDBOX, SandboxSpec


def scope_local() -> Scope:
    return Scope(allowed=[TargetConstraint(host="app.local")])


# --- egress -------------------------------------------------------------------
def test_metadata_endpoint_denied():
    ok, why = EgressGuard(scope_local()).check("http://169.254.169.254/latest/meta-data/")
    assert not ok and why == "metadata_or_link_local"


def test_out_of_scope_host_denied():
    ok, _ = EgressGuard(scope_local()).check("https://attacker.evil/")
    assert not ok


def test_in_scope_host_allowed():
    ok, _ = EgressGuard(scope_local()).check("https://app.local/api")
    assert ok


def test_loopback_off_by_default_on_when_enabled():
    assert EgressGuard(scope_local()).check("http://127.0.0.1:8000/")[0] is False
    assert EgressGuard(scope_local(), allow_loopback=True).check("http://127.0.0.1:8000/")[0] is True


def test_private_ip_requires_explicit_cidr():
    assert EgressGuard(scope_local()).check("http://10.0.0.5:80/")[0] is False
    assert EgressGuard(scope_local(), allowed_cidrs=["10.0.0.0/8"]).check("http://10.0.0.5:80/")[0] is True


def test_attempts_are_recorded():
    g = EgressGuard(scope_local())
    g.check("https://attacker.evil/")
    assert g.attempts[-1].allowed is False and g.attempts[-1].host == "attacker.evil"


# --- sandbox ------------------------------------------------------------------
def test_default_spec_is_safe():
    assert DEFAULT_SANDBOX.validate() == []


def test_docker_socket_flagged():
    assert "docker_socket_exposed" in SandboxSpec(docker_socket=True).validate()


def test_writable_root_flagged():
    assert "writable_root" in SandboxSpec(read_only_root=False).validate()


def test_host_creds_and_metadata_flagged():
    v = SandboxSpec(host_credentials=True, cloud_metadata=True).validate()
    assert "host_credentials_mounted" in v and "cloud_metadata_reachable" in v


def test_package_manager_flagged():
    assert "package_manager_available" in SandboxSpec(package_manager=True).validate()


def test_unrestricted_network_flagged():
    assert "unrestricted_network" in SandboxSpec(network="host").validate()
