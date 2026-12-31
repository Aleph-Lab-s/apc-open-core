# AWS IAM action-binding example

Run locally:

```bash
python -m pip install -e .
python examples/aws_iam_guard/demo.py
```

The example is deliberately effect-free. It simulates `iam:AttachRolePolicy`; it does not import boto3, read AWS credentials, or contact AWS.
