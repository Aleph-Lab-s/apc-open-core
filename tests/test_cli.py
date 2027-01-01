from __future__ import annotations

import base64
import json
import os
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aleph_apc_mcp.binding import verify_permit
from aleph_apc_mcp.cli import main


def test_init_creates_non_overwriting_keypair(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["apc", "init"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0

    private_path = tmp_path / ".apc" / "signing-key"
    public_path = tmp_path / ".apc" / "trusted-public-key"
    assert private_path.exists() and public_path.exists()
    if os.name == "posix":
        assert private_path.stat().st_mode & 0o777 == 0o600
        assert (tmp_path / ".apc").stat().st_mode & 0o777 == 0o700

    original = private_path.read_text()
    with pytest.raises(SystemExit) as second:
        main()
    assert second.value.code == 2
    assert private_path.read_text() == original
    assert "APC_TRUSTED_PUBLIC_KEY=" in capsys.readouterr().out


def test_issue_cli_produces_verifiable_permit(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["apc", "init"])
    with pytest.raises(SystemExit):
        main()
    capsys.readouterr()  # Discard the key-setup messages before capturing the permit JSON.

    parameters = {"role_name": "staging-role", "policy_arn": "readonly"}
    (tmp_path / "parameters.json").write_text(json.dumps(parameters))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "apc", "issue",
            "--action", "iam:AttachRolePolicy",
            "--resource", "role/staging-role",
            "--parameters", "parameters.json",
        ],
    )
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0
    permit = json.loads(capsys.readouterr().out)

    raw = base64.urlsafe_b64decode(
        (tmp_path / ".apc" / "signing-key").read_text().strip() + "=="
    )
    public_key = Ed25519PrivateKey.from_private_bytes(raw).public_key()
    payload = verify_permit(
        public_key,
        permit,
        expected_action="iam:AttachRolePolicy",
        expected_resource="role/staging-role",
        expected_parameters=parameters,
    )
    assert payload["action"] == "iam:AttachRolePolicy"
