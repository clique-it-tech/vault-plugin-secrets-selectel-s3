# Changelog

## [1.5.3](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.5.2...v1.5.3) (2026-12-30)

### Dependencies

* Update Vault SDK to v0.26.0 and AWS SDK for Go to v1.51.2 and refresh transitive dependencies.

## [1.5.2](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.5.1...v1.5.2) (2026-12-30)


### Bug Fixes

* **deps:** update Go to 1.26.12 and dependencies, drop Renovate ([#19](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/issues/19)) ([3f02a43](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/3f02a43bc39c27534ddbdc76b41c8f9b2bb41551))

## [1.5.1](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.5.0...v1.5.1) (2026-11-04)


### Bug Fixes

* bump vulnerable dependencies and scan with govulncheck ([#15](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/issues/15)) ([617de42](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/617de425a02f21234dbda7e9712593338614fe26))

## [1.5.0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.4.0...v1.5.0) (2026-08-21)


### Features

* hold one key for consumers that re-read on a timer ([#12](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/issues/12)) ([9e8aeb0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/9e8aeb042cab0ecc74401c77913bffede66f1064))

## [1.4.0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.3.1...v1.4.0) (2026-08-20)


### Features

* remove named statements from a bucket policy ([#10](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/issues/10)) ([b2ec1f2](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/b2ec1f262adfefba4b14f99086dc6a7ffb664ac7))

## [1.3.1](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.3.0...v1.3.1) (2026-08-20)


### Bug Fixes

* stop reporting leased keys as orphans ([#8](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/issues/8)) ([660ba7f](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/660ba7f27db64fcf3fa2d53d8227a0279d47a40b))

## [1.3.0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.2.0...v1.3.0) (2026-08-20)


### Features

* adopt a bucket the engine cannot read yet ([6bef766](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/6bef766306d790a6b5a1a6cb8df105f29b423355))

## [1.2.0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.1.1...v1.2.0) (2026-08-20)


### Features

* rotate the engine password from the engine ([9cd5916](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/9cd5916f934ed49b1240ab7100ca45d6d09017f5))

## [1.1.1](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.1.0...v1.1.1) (2026-08-20)


### Bug Fixes

* read policies as the engine, not as a consumer ([00303d5](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/00303d53ca6165c63efd5d4731b8c511eb0ae665))

## [1.1.0](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.0.2...v1.1.0) (2026-08-20)


### Features

* borrow a sibling role to read a bucket policy ([e2c638e](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/e2c638e995b6e4c382ce0665c228ebdb9ec96186))

## [1.0.2](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.0.1...v1.0.2) (2026-08-20)


### Bug Fixes

* send the payload hash header when signing s3 requests ([e94e07a](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/e94e07ab208b670ebd07044c7811a57b747c0126))

## [1.0.1](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/compare/v1.0.0...v1.0.1) (2026-08-20)


### Bug Fixes

* read the bucket policy as the role's own user ([29ec42a](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/29ec42a5f7b04c86d3dea99fef0537515e44e1d7))

## 1.0.0 (2026-08-20)


### Features

* provision the service user and bucket policy from the role ([01ff7e3](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/01ff7e32084e659f12a6e6c97a49c0175181ee0b))
* selectel s3 secrets engine ([f4b214c](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/f4b214c88a28b4588711fe4246a8a80b93d4e73e))


### Bug Fixes

* scope the iam token to the account ([3fc1d1c](https://github.com/clique-it-tech/vault-plugin-secrets-selectel-s3/commit/3fc1d1c7ea91fcbb414c3a8d918985ac2573abbf))
