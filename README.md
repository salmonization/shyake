# Shyake

Shyake is a post-quantum, end-to-end encrypted mail system.

[**Technical Specification**](./SPEC.md)

## Status

[PLAN.md](./PLAN.md) gives the order of the remaining work.

Protocol:

- [x] The specification, and the decisions behind it ([docs/DECISIONS.md](./docs/DECISIONS.md))
- [x] Conformance vectors ([conformance/vectors](./conformance/vectors))
- [x] Conformance suites for instances and for federation ([conformance/suite](./conformance/suite))

Libraries:

- [x] libshyake-go ([lib/go](./lib/go))
- [ ] libshyake, in C
  - [ ] The cryptographic layer (in review)
  - [ ] The public API, and the objects of an identity
  - [ ] Mail
  - [ ] Account export, identity changes, signed requests, notifications, links, proof of work
  - [ ] JSON answers and HTTP requests
- [ ] libshyake-rs, in Rust (deferred)

Servers:

- [x] shyake-server-go, for self-hosting ([server/go](./server/go))
- [x] shyake-server-cf, on Cloudflare Workers ([server/cf](./server/cf))
- [ ] The share of an inbox per sender (SPEC.md §12.4), in both servers
- [ ] Measurements on an instance deployed to Cloudflare

Clients:

- [ ] Shyake, the command line client
- [ ] Mailing lists: the program that runs a list, and a guide for users
- [ ] CocoaShyake (macOS), NTShyake (Windows), Shyake GTK (Linux, BSD), Shyake WebUI
- [ ] GPShyake (deferred)

Before the first release:

- [ ] The release workflow
- [ ] A threat model, and SECURITY.md

Review:

- [ ] A symbolic model of the protocol in ProVerif or Tamarin
- [ ] The edge-case vectors of Wycheproof and CCTV for ML-KEM and ML-DSA
- [ ] Scheduled fuzzing, longer than the smoke tests
- [ ] A public call for review
