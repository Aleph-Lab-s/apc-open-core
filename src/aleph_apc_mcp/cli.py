"""Command-line tools for local APC developer workflows."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .binding import issue_permit, public_key_bytes
from .canonical import CanonicalizationError, strict_json_loads


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode_key(value: str) -> bytes:
    try:
        padded = value.strip() + "=" * (-len(value.strip()) % 4)
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("private key file is not valid Base64URL") from exc
    if len(raw) != 32:
        raise ValueError("private key must contain a raw 32-byte Ed25519 seed")
    return raw


def _write_new(path: Path, content: str, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(content)
            stream.write("\n")
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _init(args: argparse.Namespace) -> int:
    directory = Path(args.directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        directory.chmod(0o700)
    private_path = directory / "signing-key"
    public_path = directory / "trusted-public-key"
    if private_path.exists() or public_path.exists():
        raise FileExistsError(
            f"APC key files already exist in {directory}; refusing to overwrite them"
        )

    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = public_key_bytes(private_key.public_key())
    _write_new(private_path, _encode(private_raw), 0o600)
    try:
        _write_new(public_path, _encode(public_raw), 0o644)
    except Exception:
        private_path.unlink(missing_ok=True)
        raise

    print("APC local signing identity created.")
    print(f"Private key: {private_path} (keep secret; never give it to an agent)")
    print(f"Public key:  {public_path}")
    print(f"APC_TRUSTED_PUBLIC_KEY={_encode(public_raw)}")
    print("This creates a local development key only; it does not issue a permit.")
    return 0


def _issue(args: argparse.Namespace) -> int:
    key_path = Path(args.private_key).expanduser()
    try:
        private_raw = _decode_key(key_path.read_text(encoding="ascii"))
        private_key = Ed25519PrivateKey.from_private_bytes(private_raw)
        parsed: Any = strict_json_loads(Path(args.parameters).read_text(encoding="utf-8"))
    except (OSError, ValueError, CanonicalizationError) as exc:
        raise ValueError(f"cannot load signing key or parameters: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("parameters JSON must be an object")

    permit = issue_permit(
        private_key,
        action=args.action,
        resource=args.resource,
        parameters=parsed,
        ttl_seconds=args.ttl,
    )
    json.dump(permit, sys.stdout, sort_keys=True, indent=2)
    sys.stdout.write("\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apc", description="Aleph APC developer CLI")
    commands = parser.add_subparsers(dest="command", required=True)

    init_parser = commands.add_parser("init", help="create a local Ed25519 signing identity")
    init_parser.add_argument("--directory", default=".apc", help="key directory (default: .apc)")
    init_parser.set_defaults(handler=_init)

    issue_parser = commands.add_parser("issue", help="issue a signed exact-action permit")
    issue_parser.add_argument("--private-key", default=".apc/signing-key")
    issue_parser.add_argument("--action", required=True)
    issue_parser.add_argument("--resource", required=True)
    issue_parser.add_argument("--parameters", required=True, help="path to a JSON object")
    issue_parser.add_argument(
        "--ttl", type=int, default=60, help="permit lifetime in seconds (1-300)"
    )
    issue_parser.set_defaults(handler=_issue)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        raise SystemExit(args.handler(args))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"apc: error: {exc}\n")


if __name__ == "__main__":
    main()
