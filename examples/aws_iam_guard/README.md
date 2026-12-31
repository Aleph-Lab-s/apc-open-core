# AWS IAM guard — local simulation

This example runs entirely on the developer machine. It creates an ephemeral Ed25519 key pair, signs an exact `iam:AttachRolePolicy` permit for `staging-role`, and routes both calls through the same verification middleware. It does not import boto3, use AWS credentials, or call AWS.

Run from the repository root:

```bash
python -m pip install -e .
PYTHONPATH=src python examples/aws_iam_guard/demo.py
```

Expected output:

```text
ALLOW: SIMULATED iam:AttachRolePolicy -> staging-role (arn:aws:iam::aws:policy/ReadOnlyAccess)
DENY: prompt-injected target mutation blocked (resource does not match the signed permit)
```

The mutation fails before the effect handler is called. This is a local boundary demonstration, not an AWS adapter or security certification.
