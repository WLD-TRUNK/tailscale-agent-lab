# Security Policy & Scope

## Reference Sample Scope

This repository publishes minimal reference code and example policy snippets using RFC 5737 documentation addresses (`192.0.2.x`).

- Do **not** paste `examples/policy.example.json` directly into a production tailnet without preserving your own recovery access and adapting tags/hosts.
- Do **not** expose `relay_api.py` on a network without real transport authentication (such as Tailscale peer identity verification over HTTPS), persistent idempotency records, audit logging, and an isolated AI-dedicated 1Password vault.

## Reporting Issues Safely

If you find a defect in the reference logic or documentation, open an issue describing only the file, line, and technical discrepancy. **Never attach** live Tailscale policies, real IP addresses, hostnames, SSH keys, `.env` files, 1Password tokens, or private logs.
