# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## [v0.3.0](https://github.com/weebo-si-operator/weebo-netbird/compare/adf530091a92c5fd527ce0759216135d42006da3..v0.3.0) - 2026-12-14
#### Features
- (**version**) support NetBird 0.85 - ([adf5300](https://github.com/weebo-si-operator/weebo-netbird/commit/adf530091a92c5fd527ce0759216135d42006da3)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.2.0](https://github.com/weebo-si-operator/weebo-netbird/compare/b19d9d454f27887b264b16e24c33310b6e0cfa08..v0.2.0) - 2026-12-07
#### Features
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**policy**) a Deny rule matches a NetbirdGroup by its NetBird name too - ([b19d9d4](https://github.com/weebo-si-operator/weebo-netbird/commit/b19d9d454f27887b264b16e24c33310b6e0cfa08)) - Max Batleforc, Claude Opus 5.5
- (**webhook**) one NetbirdGroup per NetBird group name and server - ([278fbcf](https://github.com/weebo-si-operator/weebo-netbird/commit/278fbcfdab1dfe82c17dabcc6809d6118ba237e7)) - Max Batleforc, Claude Opus 5.5
#### Build system
- (**deps**) move to weebo-operator-kit v0.38.0 - ([c928468](https://github.com/weebo-si-operator/weebo-netbird/commit/c92846814fae770cbdccb064d62d51245aac08ec)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.4](https://github.com/weebo-si-operator/weebo-netbird/compare/74d291cd967a43c10041eafa01803c502b779e27..v0.1.4) - 2026-12-04
#### Documentation
- fill the gaps of a completeness pass - ([74d291c](https://github.com/weebo-si-operator/weebo-netbird/commit/74d291cd967a43c10041eafa01803c502b779e27)) - Max Batleforc, Claude Opus 5.5
#### Build system
- (**deps**) move to weebo-operator-kit v0.37.0 - ([a1cdcfe](https://github.com/weebo-si-operator/weebo-netbird/commit/a1cdcfed4c67778899219c68659816433812dbd8)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.3](https://github.com/weebo-si-operator/weebo-netbird/compare/bd710942f47497abb29e7424a2788b4b2ced32fb..v0.1.3) - 2026-12-04
#### Features
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**api**) a policy rule states bidirectional, no default - ([579d59f](https://github.com/weebo-si-operator/weebo-netbird/commit/579d59f315aef943ed27acc071f4750a5c7cccca)) - Max Batleforc, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**api**) require a name on every network router - ([62ceb32](https://github.com/weebo-si-operator/weebo-netbird/commit/62ceb32ffc445ebe6d7e4416b0f6518447920917)) - Max Batleforc, Claude Opus 5.5
- (**policy**) sourcePostureChecks by NetBird name - ([6c29d09](https://github.com/weebo-si-operator/weebo-netbird/commit/6c29d09e48ffe6e983636409fc1dcb8f7cc50ec0)) - Max Batleforc, Claude Opus 5.5
- (**policy**) flag and refuse NetBird policy names given twice - ([b3b0081](https://github.com/weebo-si-operator/weebo-netbird/commit/b3b008176e99368ac758b46afe81dac14413b64c)) - Max Batleforc, Claude Opus 5.5
#### Bug Fixes
- (**network**) keep a network resource a policy still names (ResourceInUse) - ([3fa5e11](https://github.com/weebo-si-operator/weebo-netbird/commit/3fa5e11f23e65cfa565c05808ce3e3c165a87bdb)) - Max Batleforc, Claude Opus 5.5
- (**network**) record resources and routers as soon as they are created - ([bd71094](https://github.com/weebo-si-operator/weebo-netbird/commit/bd710942f47497abb29e7424a2788b4b2ced32fb)) - Max Batleforc, Claude Opus 5.5
#### Documentation
- (**handoff**) v0.1.3 state - ([3e1e965](https://github.com/weebo-si-operator/weebo-netbird/commit/3e1e965d99854537d17d88dcf293f3b80f53dbd2)) - Max Batleforc, Claude Opus 5.5
- (**handoff**) policy names, posture checks, explicit bidirectional - ([810f036](https://github.com/weebo-si-operator/weebo-netbird/commit/810f0360f0ba3f325b37599b1d328670a1290188)) - Max Batleforc, Claude Opus 5.5
- (**policy**) one resource per rule side, several through a group - ([64d3246](https://github.com/weebo-si-operator/weebo-netbird/commit/64d32467f6b65d5ad0f3f10b76dde59d029caf53)) - Max Batleforc, Claude Opus 5.5
#### Miscellaneous Chores
- merge fix/policy (policy names, posture checks, explicit bidirectional) - ([19ee5cf](https://github.com/weebo-si-operator/weebo-netbird/commit/19ee5cfe5dcb2ec292b48382facb1f2a3029014c)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.2](https://github.com/weebo-si-operator/weebo-netbird/compare/c6223bc8be6e794cb0d4a7285fbb4e6da6d4df69..v0.1.2) - 2026-12-04
#### Features
- (**adapters**) meter and bound NetBird API calls per server - ([ec97052](https://github.com/weebo-si-operator/weebo-netbird/commit/ec9705298c96a810ac1cdaf92004d30216997981)) - Max Batleforc, Claude Opus 5.5
#### Bug Fixes
- (**adapters**) compare claims and account settings by NetBird server - ([0f044da](https://github.com/weebo-si-operator/weebo-netbird/commit/0f044da4a18b17731d97d6bb2190eac50451da4c)) - Max Batleforc, Claude Opus 5.5
- (**application**) pin single peers, report a create whose answer was lost - ([323be73](https://github.com/weebo-si-operator/weebo-netbird/commit/323be73945363b05f2938552769c5e4093ce3c64)) - Max Batleforc, Claude Opus 5.5
- (**application**) setup keys never pile up live keys or stray values - ([cebdb8b](https://github.com/weebo-si-operator/weebo-netbird/commit/cebdb8b8917754eaded4d6c3e1568758b637a75e)) - Max Batleforc, Claude Opus 5.5
- (**application**) send CIDRs, IPs and domains in canonical form - ([f2b3dc5](https://github.com/weebo-si-operator/weebo-netbird/commit/f2b3dc5f734df8c42d6aa97a602ff0aabfd21a51)) - Max Batleforc, Claude Opus 5.5
- (**application**) record a created object's id before the reconcile ends - ([c6223bc](https://github.com/weebo-si-operator/weebo-netbird/commit/c6223bc8be6e794cb0d4a7285fbb4e6da6d4df69)) - Max Batleforc, Claude Opus 5.5
- (**chart**) refuse a restricted egress without a NetBird rule - ([24b4f89](https://github.com/weebo-si-operator/weebo-netbird/commit/24b4f897962f529e4eb05fe54319eefb7ecc7e83)) - Max Batleforc, Claude Opus 5.5
- (**instance**) never rotate a token the operator can't prove is its own - ([4a6caee](https://github.com/weebo-si-operator/weebo-netbird/commit/4a6caee5d469d8964774230d99d608104e178c6b)) - Max Batleforc, Claude Opus 5.5
#### Documentation
- (**api**) describe the CRD fields that had no description - ([9d6e1c5](https://github.com/weebo-si-operator/weebo-netbird/commit/9d6e1c52abbce58d77bf628ad421f7b3e1ec477a)) - Max Batleforc, Claude Opus 5.5
- (**examples**) one commented manifest per kind - ([6d41dd2](https://github.com/weebo-si-operator/weebo-netbird/commit/6d41dd2c88b58dc37b696d10667ef74d072152c1)) - Max Batleforc, Claude Opus 5.5
- (**handoff**) v0.1.2 state, apiserver load at rest - ([d099575](https://github.com/weebo-si-operator/weebo-netbird/commit/d09957504416d145cc6036a13f50411a59e6b8e2)) - Max Batleforc, Claude Opus 5.5
- (**handoff**) the window left by NetBird's full-replace PUTs - ([69ff3bf](https://github.com/weebo-si-operator/weebo-netbird/commit/69ff3bfebd276f23fac99f561f8f604cb5e5a3e4)) - Max Batleforc, Claude Opus 5.5
- monitoring and troubleshooting on the v0.1.2 metrics, alerts and reasons - ([2239110](https://github.com/weebo-si-operator/weebo-netbird/commit/2239110aef118b9020c58ec7a7b181339e667ca9)) - Max Batleforc, Claude Opus 5.5
- operator guides (install, operations, monitoring, HA, security, troubleshooting, backup, migration, verify a release) - ([b531f13](https://github.com/weebo-si-operator/weebo-netbird/commit/b531f13318f787ad8596138b64c534bc1981dfaa)) - Max Batleforc, Claude Opus 5.5
#### Tests
- (**e2e**) kind end to end against a disposable NetBird 0.84.1 - ([c3a0036](https://github.com/weebo-si-operator/weebo-netbird/commit/c3a0036d32b602b5150c3aee99e91bf2fdc20b52)) - Max Batleforc, Claude Opus 5.5
- (**perf**) resource budget run against envtest and a fake NetBird - ([1bc802a](https://github.com/weebo-si-operator/weebo-netbird/commit/1bc802a6507429fbc6f19c59d791ac8285e4fa59)) - Max Batleforc, Claude Opus 5.5
#### Continuous Integration
- weekly resource budget run (the kit's perf workflow) - ([d5f6244](https://github.com/weebo-si-operator/weebo-netbird/commit/d5f62443f5b3b06a714a4af4ded28d8719b3303d)) - Max Batleforc, Claude Opus 5.5
- docs site to GitHub Pages, manual release - ([5d3b329](https://github.com/weebo-si-operator/weebo-netbird/commit/5d3b329bd6f0b246f15fa752bff9642f2dc46ca9)) - Max Batleforc, Claude Opus 5.5
#### Miscellaneous Chores
- merge fix/perf (resource budget harness and weekly workflow) - ([9718509](https://github.com/weebo-si-operator/weebo-netbird/commit/971850986aa5b313b17a39003d3154f291151ed1)) - Max Batleforc, Claude Opus 5.5
- merge fix/core (metered gateway, canonical values, pinned peers, one server per URL) - ([7b04cea](https://github.com/weebo-si-operator/weebo-netbird/commit/7b04cea0cf029b7bd9b50dfbfad34201f1447e3a)) - Max Batleforc, Claude Opus 5.5
- merge fix/ops (e2e on kind, docs-pages and release workflows, examples, chart egress check) - ([bd2dce9](https://github.com/weebo-si-operator/weebo-netbird/commit/bd2dce9d0ab367712c142bf744b98ae4c9e076ae)) - Max Batleforc, Claude Opus 5.5
- merge fix/docs (operator guides, CRD field descriptions) - ([edba83d](https://github.com/weebo-si-operator/weebo-netbird/commit/edba83d7959b3a16e322dbb385a4d049a9007566)) - Max Batleforc, Claude Opus 5.5
- merge fix/token (token rotation and instance fixes) - ([0f3dcd9](https://github.com/weebo-si-operator/weebo-netbird/commit/0f3dcd9f1166823391df9bf7183c4b23596273e5)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.1](https://github.com/weebo-si-operator/weebo-netbird/compare/9a1ad28b2969ee468ceb3d14361ad1fb159d9dcd..v0.1.1) - 2026-12-04
#### Bug Fixes
- (**image**) core-runtime of 2026-12-02, drop the stale exceptions - ([9a1ad28](https://github.com/weebo-si-operator/weebo-netbird/commit/9a1ad28b2969ee468ceb3d14361ad1fb159d9dcd)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.0](https://github.com/weebo-si-operator/weebo-netbird/compare/e9e9a6a4a125c82430426b13946312bc4428d0cf..v0.1.0) - 2026-12-04
#### Features
- (**application**) adoption plan for the importer (D14, D27) - ([4bae61f](https://github.com/weebo-si-operator/weebo-netbird/commit/4bae61f0049e7d0ec63491916cf594c2f1de66bc)) - Max Batleforc, Claude Opus 5.5
- (**importer**) weebo-netbird-importer binds paused CRs to NetBird objects - ([61ec929](https://github.com/weebo-si-operator/weebo-netbird/commit/61ec929ec6a033d1594448f234e6b6a5464b1a73)) - Max Batleforc, Claude Opus 5.5
- netbird client and the v0.1 kinds - ([9df53a1](https://github.com/weebo-si-operator/weebo-netbird/commit/9df53a1f036e78ccd71b6116ac81ac3afea4ad95)) - Max Batleforc, Claude Opus 5.5
#### Bug Fixes
- (**adapters-outbound**) write a renewed token with a plain merge patch - ([47b5ca4](https://github.com/weebo-si-operator/weebo-netbird/commit/47b5ca46743cbcc698ea45331c7b827907698f26)) - Max Batleforc, Claude Opus 5.5
- peers in namespace policies, resumable setup key rotation - ([a496db3](https://github.com/weebo-si-operator/weebo-netbird/commit/a496db3a7e90aa69d7a9b7f70cba37a3270af6bf)) - Max Batleforc, Claude Opus 5.5
#### Documentation
- handoff on the pushed repo, live tests re-run - ([2863dcf](https://github.com/weebo-si-operator/weebo-netbird/commit/2863dcfea877ce02c6c9fcce7d2eedc9dffd006f)) - Max Batleforc, Claude Opus 5.5
- agent instructions (CLAUDE.md) - ([8494a02](https://github.com/weebo-si-operator/weebo-netbird/commit/8494a0218b82d8a53028c7fb560c5423d09b42c6)) - Max Batleforc, Claude Opus 5.5
- importing guide, handoff on kit v0.36.0 and the importer - ([b35940c](https://github.com/weebo-si-operator/weebo-netbird/commit/b35940c87d58792daf626bd1c14b8f58a70a5613)) - Max Batleforc, Claude Opus 5.5
- docs site, spike findings and handoff - ([097ee5f](https://github.com/weebo-si-operator/weebo-netbird/commit/097ee5fc103c0af6fd8f88ae777e7726c0aab811)) - Max Batleforc, Claude Opus 5.5
#### Tests
- (**adapters-inbound**) the webhook and the namespace policy controller on envtest - ([1a8e8eb](https://github.com/weebo-si-operator/weebo-netbird/commit/1a8e8eb77e27f46bbc625c89dc3e63666c0b5ef6)) - Max Batleforc, Claude Opus 5.5
- (**application**) admission checks, group and peer references, the import dry run - ([a8111be](https://github.com/weebo-si-operator/weebo-netbird/commit/a8111beb0166200616fec55e1ad94d07c24272e9)) - Max Batleforc, Claude Opus 5.5
- (**netbird-client**) bootstrap calls and failed answers against wiremock - ([f36b0a1](https://github.com/weebo-si-operator/weebo-netbird/commit/f36b0a1169a2b1995a32f23f0aa192f260ee4d42)) - Max Batleforc, Claude Opus 5.5
#### Build system
- (**coverage**) fail under 90%, the binaries' main.rs left out - ([dc0e86c](https://github.com/weebo-si-operator/weebo-netbird/commit/dc0e86cbac1d1e0d4a2424840152b9d63b48a6cc)) - Max Batleforc, Claude Opus 5.5
- (**coverage**) measure under the live netbird-server - ([a48b704](https://github.com/weebo-si-operator/weebo-netbird/commit/a48b704d628305c204033b9a9e5fbfef20a353ba)) - Max Batleforc, Claude Opus 5.5
- ![BREAKING](https://img.shields.io/badge/BREAKING-red) (**deps**) move to weebo-operator-kit v0.36.0 - ([1fa16aa](https://github.com/weebo-si-operator/weebo-netbird/commit/1fa16aa4b7f3fd78c458461f60d2a5bc99fe169e)) - Max Batleforc, Claude Opus 5.5
#### Miscellaneous Chores
- generate from weebo-operator-kit v0.35.0 templates/operator - ([e9e9a6a](https://github.com/weebo-si-operator/weebo-netbird/commit/e9e9a6a4a125c82430426b13946312bc4428d0cf)) - Max Batleforc, Claude Opus 5.5

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).