# Tailscale Agent Lab — Reference Code for 4-Layer Muse Isolation & Zero-Exposure 1Password Relay

[日本語](README.md) · English

Minimal reference configuration and core Python sample code for isolating Meta's **Muse** agent on Tailscale—covering what lies beyond basic ACLs: **Cartesian-product grant traps, external LAN/IPv6 isolation, PC-initiated SFTP handoff, and a Zero-Exposure 1Password Relay API**.

![4-Layer Muse Isolation & Zero-Exposure 1Password Relay Reference Architecture](assets/architecture.svg)

## Contents

| File | Description |
|---|---|
| [examples/policy.example.json](examples/policy.example.json) | Reference Tailscale policy removing default allow-all, splitting `grants` per destination (`owner-pc -> tag:vault-relay:443` reserved for owner health checks; assumes Tailscale Device Approval for re-linked nodes), separating `grants.src` (`owner-pc`) from `ssh.src` (`owner@example.com`), and locking boundaries with `tests` / `sshTests` |
| [relay_api.py](relay_api.py) | Core reference implementation of a Zero-Exposure 1Password Relay: generates secrets server-side via `secrets.token_urlsafe`, stores them through a `VaultStore` protocol boundary, hard-disables `read`, returns only `item` / `item_id` / `version` on writes (`item` / `exists` on existence checks), and separates `create` from `rotate` |
| [test_reference.py](test_reference.py) | Standard-library `unittest` suite verifying all 120 network assertions, all 6 `sshTests` login assertions, SSH selector rules, zero secret leakage in responses, in-process `request_id` idempotency, and `create` vs `rotate` separation |

## Run the Verification Tests (Python 3.10+ Standard Library Only)

```sh
python -B -X utf8 -m unittest discover -v
```

## Verified Scope & Non-Goals

This repository provides reference patterns and unit-tested core logic; it does **not** audit, simulate, or certify live networks or host firewalls.

- **Verified in this repository**:
  - Logical consistency of `examples/policy.example.json` across 120 directed edges (4 allowed, 116 denied), all 6 `sshTests` assertions, and Tailscale selector rules (`hosts` alias in `grants.src` vs user identity in `ssh.src`).
  - `relay_api.py` contract with `InMemoryVaultStore` (in-process memory scope): CSPRNG secret generation inside the store, zero secret bytes in responses, unconditional `read` rejection, `request_id` replay safety (retries never overwrite stored secrets), and `create` vs `rotate` enforcement.
- **Outside scope (operator responsibilities)**:
  - Verifying actual IPv4/IPv6 LAN isolation on your hypervisor switch, VLAN, router, and host firewall.
  - Preserving administrative recovery paths before editing a live tailnet (`examples/policy.example.json` uses RFC 5737 fictional addresses `192.0.2.x` and must not be pasted verbatim into production).
  - Wrapping `relay_api.py` with a real tailnet HTTPS listener, Tailscale WhoIs caller verification, persistent idempotency storage, audit logs, and a live 1Password SDK/CLI `VaultStore` adapter.

See [SECURITY.md](SECURITY.md) before opening issues.

## License

The code, example policies, documentation, and diagrams in this repository are licensed under the [MIT License](LICENSE).
