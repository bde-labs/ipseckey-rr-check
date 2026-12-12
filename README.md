Check one saved IPSECKEY line for precedence, gateway, algorithm, and key.

[![Checks](https://github.com/bde-labs/ipseckey-rr-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/ipseckey-rr-check/actions/workflows/checks.yml)

## Quickstart

Run directly with uvx:

```sh
uvx --from git+https://github.com/bde-labs/ipseckey-rr-check ipseckey-rr-check samples/clean.txt
```

Or install with pipx:

```sh
pipx install git+https://github.com/bde-labs/ipseckey-rr-check
ipseckey-rr-check samples/clean.txt
```

From a checkout, use Python:

```sh
python3 -B -m ipseckey_rr_check samples/failing.txt
```

Output:

```text
error bad-algorithm
```

A valid line prints nothing and exits 0. A finding exits 1. Usage and unreadable paths exit 2.

## What it checks

The tool checks one saved line's precedence, gateway type and text, algorithm, and optional canonical base64 key. It accepts an optional IPSECKEY prefix.

## Scope

This offline checker does not query DNS or validate key byte layouts, record ordering, owner names, TTLs, or classes. Zone comments and parentheses are not supported. It does not enforce the wire-name length limit or accept address prefixes and zone indexes.

## Contributing

Run `bash check` before submitting changes. The tests use only Python's standard library.
