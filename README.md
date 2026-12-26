# Shyake

Shyake is a post-quantum, end-to-end encrypted mail system.

Specification: [SPEC.md](./SPEC.md).

## Verified Identities

Two people compare a fingerprint once, in person or over a channel they already trust. From then
on, each client knows when anyone else claims the other's address. A user whose identity key is
stolen replaces it with the recovery phrase, and contacts follow the replacement without comparing
again (SPEC.md §8).

[xkcd 3338, *Internet Friends*](https://xkcd.com/3338/) shows the problem that this answers.
Thanks to Randall Munroe for it.

## Status

[PLAN.md](./PLAN.md) gives the order of the remaining work.

Protocol:

- [x] The specification, and the decisions behind it ([docs/DECISIONS.md](./docs/DECISIONS.md))
- [x] Conformance vectors ([conformance/vectors](./conformance/vectors))
- [x] Conformance suites for instances and for federation ([conformance/suite](./conformance/suite))

Libraries:

- [x] libshyake-go ([lib/go](./lib/go))
- [ ] libshyake, in C
  - [x] The cryptographic layer ([lib/c](./lib/c))
  - [x] The public API, and the objects of an identity
  - [ ] Mail, and identity changes
  - [ ] Account export, signed requests, notifications, links, proof of work
  - [ ] JSON answers and HTTP requests
- [ ] libshyake-rs, in Rust (deferred)

Servers:

- [x] shyake-server-go, for self-hosting ([server/go](./server/go))
- [x] shyake-server-worker, on Cloudflare Workers or workerd ([server/worker](./server/worker))
- [x] The share of an inbox per sender (SPEC.md §12.4), in both servers
- [ ] Measurements on an instance deployed to Cloudflare

Clients:

- [ ] Shyake, the command line client for POSIX systems
- [ ] CocoaShyake, for macOS
- [ ] NTShyake, for Windows
- [ ] Shyake GTK, for Linux and BSD
- [ ] Shyake WebUI
- [ ] 9shyake, for Plan 9, tested on 9front (under consideration)
- [ ] GPShyake (deferred)

Mailing lists:

- [ ] shoal, the program that runs a list
- [ ] A guide for users

Before the first release:

- [ ] The release workflow
- [x] A threat model ([docs/THREAT-MODEL.md](./docs/THREAT-MODEL.md))
- [ ] SECURITY.md

Review:

- [ ] A symbolic model of the protocol in ProVerif or Tamarin
- [ ] The edge-case vectors of Wycheproof and CCTV for ML-KEM and ML-DSA
- [ ] Scheduled fuzzing, longer than the smoke tests
- [ ] A public call for review

## Use of AI

Shyake is built with AI coding agents. The maintainer directs the work and makes the decisions of
[docs/DECISIONS.md](./docs/DECISIONS.md). AI coding sessions write the specification, the code, and
the tests, each component on its own branch. Another session reviews every change before it is
merged, by running the checks of [docs/WORKFLOW.md](./docs/WORKFLOW.md): CI, the conformance
suites against every pair of servers, mutation tests, and tests that compare two implementations.

No person has audited the code. [PLAN.md](./PLAN.md) lists the review that takes the place of an
audit, and [docs/THREAT-MODEL.md](./docs/THREAT-MODEL.md) lists the known limits.

## Acknowledgments

Shyake builds on these projects:

- lib/c takes ML-KEM and ML-DSA from mlkem-native and mldsa-native of the
  [PQ Code Package](https://github.com/pq-code-package), and everything else from
  [libsodium](https://github.com/jedisct1/libsodium).
- lib/go takes ML-KEM and ML-DSA from [CIRCL](https://github.com/cloudflare/circl).
- The recovery phrase uses the English word list of
  [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki).

Thank you.
