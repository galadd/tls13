# TLS 1.3 Implementation (RFC 8446)

> **WARNING:** This project is a work-in-progress and should **NOT** be used in production.

## Overview

This is a personal, educational implementation of the TLS 1.3 protocol, following [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446). It is being developed as a learning exercise to understand TLS internals and cryptography.

## Status

- **Totally unsafe and untested.**
- Many parts are incomplete or marked `TODO`.
- Alternative implementations created for crates or functionality not found elsewhere.
- Intended only for educational purposes and experimentation.

## Transport Layer

- Strictly uses **TCP** as the transport layer for communication.

## Goals

- Explore and implement TLS 1.3 handshake and cryptographic protocols.
- Build from scratch or with minimal dependencies to deepen understanding.
- Continue development and complete features in free time.

## Disclaimer

This code is **NOT** secure or audited and should **NOT** be used to protect real-world communications or sensitive data.
