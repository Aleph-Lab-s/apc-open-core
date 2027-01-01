# Exact-action authorization for MCP tool execution

MCP authorization is not one problem. A production tool call may need several independent controls:

1. **Caller identity and authority:** who is calling, and what may that principal do?
2. **Human approval provenance:** did a person actually approve this operation, or did the client merely send an `accept` response?
3. **Approval binding:** does the approval cover this exact tool, resource, and parameter set?
4. **Execution integrity:** is the approval still valid, unused, and applicable to the state being changed?

These controls are related, but none substitutes for the others.

## The gap between approval and execution

Suppose a user approves a request to create a ticket for project `OPS` with priority `normal`. A later tool invocation changes the project to `FINANCE` or the priority to `urgent`.

A server-side check that only asks whether "the user approved a ticket" is too coarse. The enforcement point needs to compare the actual invocation with the operation that was authorized.

A useful abstract permit binds at least:

- action identifier;
- resource or target;
- exact parameters (using a defined canonical representation);
- a unique request identifier or nonce;
- issue and expiry times;
- the identity/key that issued the permit.

The verifier checks the signature and all bound fields before calling the protected handler. A mismatch must stop execution.

## Why this complements OAuth

OAuth answers important questions about the client and its delegated authority. It does not automatically prove that a particular invocation's arguments were approved. Conversely, a signed, operation-bound permit does not establish the caller's identity, grant broad access, or prove that a human was involved.

A robust design composes controls:

- authenticate the caller;
- apply server-side policy and least privilege;
- obtain human approval where the risk requires it, using a flow whose provenance the server can verify;
- issue a narrowly scoped authorization artifact;
- verify the artifact at the execution boundary;
- consume its request identifier atomically;
- record the decision and outcome without logging secrets.

Do not treat a client-supplied boolean, form response, or opaque token as proof of human approval unless the server can verify how that evidence was produced.

## Canonicalization and exact matching

If structured parameters are signed, issuer and verifier must agree on one deterministic byte representation. Otherwise semantically equivalent JSON may serialize differently, or ambiguous input may be interpreted differently by different components.

Canonicalization is not a substitute for strict parsing. Reject duplicate keys, invalid types, unexpected fields, and ambiguous values before authorization. Bind the resource and action as well as the parameters; signing only a parameter blob can permit the same values to be replayed against a different operation.

## Replay protection is a storage and concurrency problem

A nonce check that lives only in one process's memory is useful for a local development kit, but it is not distributed replay protection. It does not coordinate multiple workers, survive restarts, or provide durable one-time consumption.

Production systems need an atomic consume operation in shared durable storage (or an equivalent transactional mechanism). Two concurrent requests presenting the same permit must not both pass. A fresh request for an identical business operation must have a distinct request identity; otherwise replay detection and legitimate repeat actions become indistinguishable.

Short expiry limits exposure but does not replace one-time consumption. Key rotation and revocation also need explicit policy.

## State can change after approval

Exact argument binding does not solve time-of-check/time-of-use problems. The target record, account balance, deployment state, or access policy may change between approval and mutation.

For state-sensitive actions, bind relevant preconditions (for example, an object version or expected state) and enforce them atomically with the mutation. If the precondition no longer holds, require a new authorization rather than silently applying an old approval to new state.

## A concrete implementation to inspect

[Aleph APC MCP Guard](https://github.com/Aleph-Lab-s/apc-open-core) is an open-source Developer Kit exploring this execution-boundary pattern. It verifies Ed25519-signed permits against the exact action, resource, and parameters before protected handlers execute.

Current scope matters:

- it is a local Developer Kit, not a hosted authorization control plane;
- its nonce guard is process-local and in-memory;
- local file-based signing keys are development conveniences, not a production KMS/HSM design;
- permit verification does not itself establish human approval provenance, replace OAuth/IAM, decide whether the original request is legitimate, or protect against a compromised signing authority.

The project includes a [FastMCP tool-wrapper example](https://github.com/Aleph-Lab-s/apc-open-core/tree/main/examples/mcp_tool_wrapper) showing verification before a protected HTTP operation.

## Questions worth testing in any implementation

- Change one parameter after approval: does the handler remain uncalled?
- Change only the resource or action: is the permit rejected?
- Reorder JSON keys or vary whitespace: does canonicalization produce the intended stable result?
- Submit duplicate JSON keys or unexpected fields: are they rejected before verification?
- Present the same permit concurrently to two workers: can both execute?
- Restart the process and replay a previously consumed permit: what happens?
- Rotate or revoke the signing key: are old permits rejected according to policy?
- Change the target object's version after approval: does the mutation fail atomically?
- Verify that a valid permit cannot be used by a different caller or tenant if the system's threat model requires caller/tenant binding.

The key design principle is simple: **authorization should be checked against the operation that is about to execute, not merely against an earlier description of what someone intended to do.** The surrounding identity, human-approval, state-integrity, and replay controls must still be designed and tested independently.
