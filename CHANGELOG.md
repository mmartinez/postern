# Changelog

## [0.13.1](https://github.com/mmartinez/postern/compare/v0.13.0...v0.13.1) (2026-12-31)


### Bug Fixes

* **proxy:** drop the headers of a refused upgrade and keep WebSocket offers ([#173](https://github.com/mmartinez/postern/issues/173)) ([b4ed46f](https://github.com/mmartinez/postern/commit/b4ed46fdb5e9063d55044968cbcd17041d2eabf1))
* **proxy:** keep agents from opening raw tunnels to brokered hosts ([#172](https://github.com/mmartinez/postern/issues/172)) ([a1a214b](https://github.com/mmartinez/postern/commit/a1a214b409c20ae6dc637f3900fe19bdaae22d64))


### Build System

* **deps:** bump the 1Password SDK to v0.5.0 ([#170](https://github.com/mmartinez/postern/issues/170)) ([f0f7f61](https://github.com/mmartinez/postern/commit/f0f7f61d2f4f68d0eb75030fcd6df6e6f8fdf176))
* **deps:** bump x/oauth2, cosign-installer and golangci-lint-action ([#169](https://github.com/mmartinez/postern/issues/169)) ([75ed344](https://github.com/mmartinez/postern/commit/75ed344487b9af09ce391bd6a4fb2ddb3f46022c))

## [0.13.0](https://github.com/mmartinez/postern/compare/v0.12.0...v0.13.0) (2026-12-31)


### Features

* **identity:** authenticate proxy clients and revoke live access ([#148](https://github.com/mmartinez/postern/issues/148)) ([a31f993](https://github.com/mmartinez/postern/commit/a31f9931119ecd84a46ee823d8a0db279d735983))


### Bug Fixes

* **deps:** bump Go to 1.27.5 and x/net to v0.64.0 for security advisories ([#168](https://github.com/mmartinez/postern/issues/168)) ([c28f37d](https://github.com/mmartinez/postern/commit/c28f37d05c87e940add95a8b8a1a6867445612ad))

## [0.12.0](https://github.com/mmartinez/postern/compare/v0.11.1...v0.12.0) (2026-11-08)


### Features

* **credstore:** add a keychain provider backed by the OS secret store ([#146](https://github.com/mmartinez/postern/issues/146)) ([6805ecc](https://github.com/mmartinez/postern/commit/6805ecc6a745c177e6300474c9dbfa881b6f6ac7))

## [0.11.1](https://github.com/mmartinez/postern/compare/v0.11.0...v0.11.1) (2026-11-08)


### Build System

* adopt the monorepo layout ([#130](https://github.com/mmartinez/postern/issues/130)) ([0f68095](https://github.com/mmartinez/postern/commit/0f68095230640db1fb2580c99c8ae58bd77a38fe))
* **deps:** bump goproxy to v1.9.3 ([#141](https://github.com/mmartinez/postern/issues/141)) ([5dd7be7](https://github.com/mmartinez/postern/commit/5dd7be771d0451c5e94ef6c92801eee8e10b63db))
* **web:** move the site to Astro 7 and Tailwind 4 ([#140](https://github.com/mmartinez/postern/issues/140)) ([89679ae](https://github.com/mmartinez/postern/commit/89679ae1142cbec9ff7f6d15d5839f4f443db014))

## [0.11.0](https://github.com/mmartinez/postern/compare/v0.10.3...v0.11.0) (2026-11-02)


### Features

* **approval:** approval dialogs on macOS through LocalAuthentication (Touch ID, Apple Watch, or password); not yet run on Mac hardware ([#121](https://github.com/mmartinez/postern/issues/121)) ([3a1a2e7](https://github.com/mmartinez/postern/commit/3a1a2e7e85b667c48637d8c35ba935020debd04e))
* **broker:** `approval.methods` limits approval to selected methods; requests with a method-override header always require approval, which a live grant satisfies ([#123](https://github.com/mmartinez/postern/issues/123)) ([ca8dd8b](https://github.com/mmartinez/postern/commit/ca8dd8b305a283ecec84afae4b6de0d1e200cbbf))
* **broker:** `approval.ttl` turns one approval into a time-limited grant for the rule and route ([#122](https://github.com/mmartinez/postern/issues/122)) ([b51bf04](https://github.com/mmartinez/postern/commit/b51bf045fe79aa49dd1d2014bb1cecbbd34bad3d))
* **broker:** an `approval` block makes a rule wait for an OS authentication dialog (polkit on Linux) before its credential is resolved or injected; any other answer returns 502 ([#120](https://github.com/mmartinez/postern/issues/120)) ([67f4e95](https://github.com/mmartinez/postern/commit/67f4e95180393094a3a1ecb63642a512bb17b60c))
* **broker:** stop opening approval dialogs after two refusals in 15 minutes, which lowers the risk of a pam_faillock account lock ([#120](https://github.com/mmartinez/postern/issues/120)) ([67f4e95](https://github.com/mmartinez/postern/commit/67f4e95180393094a3a1ecb63642a512bb17b60c))


### Bug Fixes

* **ca:** stop claiming the CA is trusted after a Linux ca install ([#128](https://github.com/mmartinez/postern/issues/128)) ([8a0a9c7](https://github.com/mmartinez/postern/commit/8a0a9c7df7c13ced78cddcac52eea9c8b0ed0554))

## [0.10.3](https://github.com/mmartinez/postern/compare/v0.10.2...v0.10.3) (2026-11-01)


### Bug Fixes

* **deps:** bump Go to 1.27.3 and update module dependencies ([#116](https://github.com/mmartinez/postern/issues/116)) ([6d13486](https://github.com/mmartinez/postern/commit/6d1348687fd57bec8debb585edd1f2914e09fc18))

## [0.10.2](https://github.com/mmartinez/postern/compare/v0.10.1...v0.10.2) (2026-10-10)


### Bug Fixes

* **deps:** bump Go to 1.27.2 and x/net to v0.60.0 for govulncheck ([#112](https://github.com/mmartinez/postern/issues/112)) ([31358e3](https://github.com/mmartinez/postern/commit/31358e3bc0e1cc226cef790c09442918a540b5d0))
* **devcontainer:** mark the devcontainer as in-container under Podman ([#110](https://github.com/mmartinez/postern/issues/110)) ([f25b96f](https://github.com/mmartinez/postern/commit/f25b96feb3e5b4cd4d7e06bb251d6308cd396e83))

## [0.10.1](https://github.com/mmartinez/postern/compare/v0.10.0...v0.10.1) (2026-10-04)


### Bug Fixes

* **proxy:** treat a port-less inner host as :443 in the MITM guard ([#108](https://github.com/mmartinez/postern/issues/108)) ([5b91719](https://github.com/mmartinez/postern/commit/5b91719af7e7f039f29369624ca435a56b56d966))

## [0.10.0](https://github.com/mmartinez/postern/compare/v0.9.1...v0.10.0) (2026-10-04)


### Features

* **proxy:** scrub brokered credentials out of upstream responses ([#105](https://github.com/mmartinez/postern/issues/105)) ([efd889a](https://github.com/mmartinez/postern/commit/efd889abfcbc4faa988dcc524a32f78a387b3f84))

## [0.9.1](https://github.com/mmartinez/postern/compare/v0.9.0...v0.9.1) (2026-10-02)


### Bug Fixes

* **broker:** refuse a hot reload that empties the ruleset ([#98](https://github.com/mmartinez/postern/issues/98)) ([9eeb6fe](https://github.com/mmartinez/postern/commit/9eeb6fe4c87ca5517a134d64c4385add0403db8c))

## [0.9.0](https://github.com/mmartinez/postern/compare/v0.8.0...v0.9.0) (2026-08-23)


### Features

* rule scoping, credstore-qualified refs, admin health endpoint ([#89](https://github.com/mmartinez/postern/issues/89)) ([ea09a87](https://github.com/mmartinez/postern/commit/ea09a875288684dec0312ede699b947aba3ce2ab))

## [0.8.0](https://github.com/mmartinez/postern/compare/v0.7.2...v0.8.0) (2026-08-22)


### Features

* **ca:** macOS trust-store install via security ([#80](https://github.com/mmartinez/postern/issues/80)) ([9ecf48c](https://github.com/mmartinez/postern/commit/9ecf48c04671f2599d942ecbf0eaec0d74b986a8))
* **release:** darwin targets built natively on macos runners ([#85](https://github.com/mmartinez/postern/issues/85)) ([4e54fa4](https://github.com/mmartinez/postern/commit/4e54fa46e63c7a78f6bfc24d713e9afef7a387e4))
* **test:** add black-box e2e suite ([#82](https://github.com/mmartinez/postern/issues/82)) ([88e007a](https://github.com/mmartinez/postern/commit/88e007a77d44d0eaf7a663c1d0232c8ca7565c71))


### Bug Fixes

* **ca:** unify trust-anchor contract and harden macOS revocation ([#86](https://github.com/mmartinez/postern/issues/86)) ([7c66ce2](https://github.com/mmartinez/postern/commit/7c66ce279244da1ff1f22dcf5196f36bcf3e07ae))

## [0.7.2](https://github.com/mmartinez/postern/compare/v0.7.1...v0.7.2) (2026-08-21)


### Bug Fixes

* **proxy:** track hijacked conns, reap stalled/idle tunnels, drain bounded at shutdown ([#75](https://github.com/mmartinez/postern/issues/75)) ([a83894d](https://github.com/mmartinez/postern/commit/a83894d9fa86caed1662edb80ade1ea89ea3c44c))

## [0.7.1](https://github.com/mmartinez/postern/compare/v0.7.0...v0.7.1) (2026-08-21)


### Bug Fixes

* **broker:** canonicalize trailing-dot FQDN hosts ([#73](https://github.com/mmartinez/postern/issues/73)) ([2932c69](https://github.com/mmartinez/postern/commit/2932c69ef3f4826f213dd86317e057e0f1d41445))
* **config:** survive silent watch death in config hot reload ([#72](https://github.com/mmartinez/postern/issues/72)) ([28d0c54](https://github.com/mmartinez/postern/commit/28d0c5491c96c8f6288abe0972226ae70d723343))
* **proxy:** bind inner MITM requests to the CONNECT authority ([#71](https://github.com/mmartinez/postern/issues/71)) ([381e4db](https://github.com/mmartinez/postern/commit/381e4db411c51fc744943bb8eb12e3e038c9e1e4))
* **proxy:** bound outbound transport, tunnel dials, inbound idle conns; sanitize connection errors ([#70](https://github.com/mmartinez/postern/issues/70)) ([82bccd2](https://github.com/mmartinez/postern/commit/82bccd2da0ab00021512cd5533d388c51f3b1668))

## [0.7.0](https://github.com/mmartinez/postern/compare/v0.6.1...v0.7.0) (2026-08-14)


### Features

* multi-header credential injection ([#66](https://github.com/mmartinez/postern/issues/66)) ([da10869](https://github.com/mmartinez/postern/commit/da10869cd6de9f2a9e808c462d6f1438484cc275))

## [0.6.1](https://github.com/mmartinez/postern/compare/v0.6.0...v0.6.1) (2026-08-09)


### Bug Fixes

* **proxy:** hold goproxy at 1.8.4 to keep streaming unbuffered ([#61](https://github.com/mmartinez/postern/issues/61)) ([f5f45a0](https://github.com/mmartinez/postern/commit/f5f45a01b5352b7cb97e991f4e853b67b65f7021))

## [0.6.0](https://github.com/mmartinez/postern/compare/v0.5.0...v0.6.0) (2026-06-19)


### Features

* **oauth2:** persist rotated refresh tokens across restarts ([#52](https://github.com/mmartinez/postern/issues/52)) ([65e1c7c](https://github.com/mmartinez/postern/commit/65e1c7cd83a6ff22250bcf002ae06be0af2581f3))
* **proxy:** selective MITM — tunnel non-brokered hosts ([#56](https://github.com/mmartinez/postern/issues/56)) ([237f31f](https://github.com/mmartinez/postern/commit/237f31fa76bcd680748c06575a9510c1f1bdf0cc)), closes [#55](https://github.com/mmartinez/postern/issues/55)

## [0.5.0](https://github.com/mmartinez/postern/compare/v0.4.0...v0.5.0) (2026-06-13)


### Features

* OAuth2 and OAuth 1.0a credential brokering ([#48](https://github.com/mmartinez/postern/issues/48)) ([ec5b757](https://github.com/mmartinez/postern/commit/ec5b75784bfde8436163fc56e758ef5bff430535))

## [0.4.0](https://github.com/mmartinez/postern/compare/v0.3.3...v0.4.0) (2026-06-07)


### Features

* **broker:** route placeholder tokens to per-agent secrets ([#45](https://github.com/mmartinez/postern/issues/45)) ([287fec6](https://github.com/mmartinez/postern/commit/287fec6a4162d174a394b84f7c2663c7fb80d679))

## [0.3.3](https://github.com/mmartinez/postern/compare/v0.3.2...v0.3.3) (2026-06-05)


### Bug Fixes

* **credstore:** make credential cache background-refreshing to stop 502 storms ([#43](https://github.com/mmartinez/postern/issues/43)) ([8d44947](https://github.com/mmartinez/postern/commit/8d44947968eaf693172b5545bfeb174a1461885b))

## [0.3.2](https://github.com/mmartinez/postern/compare/v0.3.1...v0.3.2) (2026-06-03)


### Bug Fixes

* **credstore:** retain 1Password SDK client so GC finalizer can't free it ([#38](https://github.com/mmartinez/postern/issues/38)) ([ae97b67](https://github.com/mmartinez/postern/commit/ae97b678ccc46fb6fc2b5506eb820d1751c02c94))

## [0.3.1](https://github.com/mmartinez/postern/compare/v0.3.0...v0.3.1) (2026-06-03)


### Bug Fixes

* **broker:** forward oversized compressed/multipart bodies instead of 413 ([#36](https://github.com/mmartinez/postern/issues/36)) ([6a9a3c8](https://github.com/mmartinez/postern/commit/6a9a3c82f68d7183a54b328d044210b6474215da))

## [0.3.0](https://github.com/mmartinez/postern/compare/v0.2.1...v0.3.0) (2026-06-03)


### Features

* **broker:** substitute placeholders in body, path, and query ([#17](https://github.com/mmartinez/postern/issues/17)) ([#32](https://github.com/mmartinez/postern/issues/32)) ([a2698e6](https://github.com/mmartinez/postern/commit/a2698e627b2c758b1d278af335e1e135252e5bff))

## [0.2.1](https://github.com/mmartinez/postern/compare/v0.2.0...v0.2.1) (2026-06-02)


### Bug Fixes

* **config:** change default proxy port to 1701 ([2217fa9](https://github.com/mmartinez/postern/commit/2217fa9820cec695e09ee50be24915c3bfd09781))

## [0.2.0](https://github.com/mmartinez/postern/compare/v0.1.1...v0.2.0) (2026-06-02)


### Features

* initial public release ([e725ba3](https://github.com/mmartinez/postern/commit/e725ba33799bfa768168ba2aea22d7546713afc5))


### Bug Fixes

* **broker:** fail closed on empty placeholder token ([d733a93](https://github.com/mmartinez/postern/commit/d733a938bd1c6641830a9c4a1017646a2002d4f1))
* **ca:** refuse CA key with group- or world-readable permissions ([052d777](https://github.com/mmartinez/postern/commit/052d7771adaae08c17607e9ef300914cb698f0dc))
* **release:** append assets to the published release (immutability off) ([686fd76](https://github.com/mmartinez/postern/commit/686fd76a89ebfc9507cad4ecd3a52e62019aba1e))
* **release:** publish release-please draft so assets survive immutable releases ([c58b010](https://github.com/mmartinez/postern/commit/c58b010fd60e26f015115b5a17b5e13d953d0b6d))

## [0.1.1](https://github.com/mmartinez/postern/compare/v0.1.0...v0.1.1) (2026-06-02)


### Bug Fixes

* **release:** publish release-please draft so assets survive immutable releases ([c58b010](https://github.com/mmartinez/postern/commit/c58b010fd60e26f015115b5a17b5e13d953d0b6d))

## [0.1.0](https://github.com/mmartinez/postern/compare/v0.0.1...v0.1.0) (2026-06-02)


### Features

* initial public release ([e725ba3](https://github.com/mmartinez/postern/commit/e725ba33799bfa768168ba2aea22d7546713afc5))


### Bug Fixes

* **broker:** fail closed on empty placeholder token ([d733a93](https://github.com/mmartinez/postern/commit/d733a938bd1c6641830a9c4a1017646a2002d4f1))
* **ca:** refuse CA key with group- or world-readable permissions ([052d777](https://github.com/mmartinez/postern/commit/052d7771adaae08c17607e9ef300914cb698f0dc))
