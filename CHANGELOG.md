# Changelog

## [0.9.0](https://github.com/developmentseed/multistore/compare/v0.8.0...v0.9.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **core:** ProxyBackend::forward now receives multipart POST requests and must send their body.
* **core:** check buffered bodies against their signed hash ([#186](https://github.com/developmentseed/multistore/issues/186))
* **core:** ForwardResponse has a new error_code field, and CompletedRequest has new required fields.
* **core:** keep the ProxyError on gateway-built error responses ([#173](https://github.com/developmentseed/multistore/issues/173))
* **auth:** ProxyError gains RequestTimeTooSkewed, and header-signed requests that fail these checks are now refused.
* **core:** make RouteHandler::handle a native async method ([#156](https://github.com/developmentseed/multistore/issues/156))

### Features

* **auth:** verify inbound SigV4 presigned URLs ([#125](https://github.com/developmentseed/multistore/issues/125)) ([cd7317d](https://github.com/developmentseed/multistore/commit/cd7317d230c0d4adff90bbc572045228c7f34f6b))
* **core:** keep the ProxyError on gateway-built error responses ([#173](https://github.com/developmentseed/multistore/issues/173)) ([57da47f](https://github.com/developmentseed/multistore/commit/57da47f636fc339dbc60ce51d0cd453c7104f6b2))
* **core:** let the backend check streamed bodies against their signed hash ([#189](https://github.com/developmentseed/multistore/issues/189)) ([297fd87](https://github.com/developmentseed/multistore/commit/297fd879647a2eabe2b44a2609787227f43e6246))
* **core:** report what happened at the backend to after_dispatch ([#179](https://github.com/developmentseed/multistore/issues/179)) ([de0a8c2](https://github.com/developmentseed/multistore/commit/de0a8c26ba505411586339fc931fda8c20182937))
* **deps:** bump worker to 0.9 for the cf-workers runtime ([#124](https://github.com/developmentseed/multistore/issues/124)) ([7361038](https://github.com/developmentseed/multistore/commit/7361038a8f31e1cce7c25df384a860545d5a2494))


### Bug Fixes

* **api:** reject versioned object requests and ListObjectVersions with 501 ([#180](https://github.com/developmentseed/multistore/issues/180)) ([bcebc08](https://github.com/developmentseed/multistore/commit/bcebc080bb240b118f30ece79acf39ffda4da915))
* **auth:** allow x-amz-content-sha256 to be unsigned in header auth ([#187](https://github.com/developmentseed/multistore/issues/187)) ([66d4900](https://github.com/developmentseed/multistore/commit/66d4900b5130cb53df28c1ead5242e0b2c128881))
* **auth:** check age and signed headers on header-signed requests ([#185](https://github.com/developmentseed/multistore/issues/185)) ([7474b58](https://github.com/developmentseed/multistore/commit/7474b5845578c15278aa1922620b144bf6c9ce54))
* **auth:** refuse requests with both header and presigned auth ([#184](https://github.com/developmentseed/multistore/issues/184)) ([218aa9a](https://github.com/developmentseed/multistore/commit/218aa9afe2a2cf50116f576bbd41bf6d950edce8))
* **cf-workers:** send Accept-Encoding on backend reads so stored encodings pass through ([#165](https://github.com/developmentseed/multistore/issues/165)) ([d857803](https://github.com/developmentseed/multistore/commit/d857803072f7a66e9261794676ee37a9268b8dcd))
* **core:** check buffered bodies against their signed hash ([#186](https://github.com/developmentseed/multistore/issues/186)) ([673fb67](https://github.com/developmentseed/multistore/commit/673fb67abfcfa92e53e280be4840d02e47f3f7b7))
* **core:** validate User-Agent up front and stop unwrapping header values ([#152](https://github.com/developmentseed/multistore/issues/152)) ([3ee610c](https://github.com/developmentseed/multistore/commit/3ee610c6077aa3ecd3c0ee349d7bfc08bbdc7f22))
* **deps:** bump quinn, rustls, serde_json, url and webpki crates to clear cargo audit advisories ([f4120ed](https://github.com/developmentseed/multistore/commit/f4120ede3411eff516291a54546da647935c8f49))
* **deps:** bump rand from 0.8.5 to 0.8.8 ([#183](https://github.com/developmentseed/multistore/issues/183)) ([25a306f](https://github.com/developmentseed/multistore/commit/25a306f1c4aae64e331cbce8bdb07f1561f51369))
* **proxy:** reject SSE-C and named-KMS-key writes instead of silently dropping them ([#174](https://github.com/developmentseed/multistore/issues/174)) ([bf8f1fc](https://github.com/developmentseed/multistore/commit/bf8f1fcc44aac840e0d5e35da367f9435c2616a9))


### Code Refactoring

* **core:** make RouteHandler::handle a native async method ([#156](https://github.com/developmentseed/multistore/issues/156)) ([ddad94b](https://github.com/developmentseed/multistore/commit/ddad94b35db75cbb852bbfcc76ab1f8b7165fcfb))

## [0.8.0](https://github.com/developmentseed/multistore/compare/v0.7.2...v0.8.0) (2026-10-01)


### ⚠ BREAKING CHANGES

* **sts:** a role must set required_audiences and subject_conditions (use ["*"] to accept any subject); RoleConfig gains allow_missing_exp_from, which struct-literal constructors must add.

### Features

* **sts:** fail closed on empty trust fields, check token type, require exp, log successes ([#146](https://github.com/developmentseed/multistore/issues/146)) ([8c86e73](https://github.com/developmentseed/multistore/commit/8c86e73e8bf4b00635db15cb6b307a9a41d2f4b2))
* **sts:** GetCallerIdentity + real configure-aws-credentials integration test ([#126](https://github.com/developmentseed/multistore/issues/126)) ([05f9e60](https://github.com/developmentseed/multistore/commit/05f9e60d21ce7bffe8d1cfd44f8075f927fdb8d9))


### Bug Fixes

* **cf-workers:** mark forwarded object responses no-transform ([#150](https://github.com/developmentseed/multistore/issues/150)) ([662314b](https://github.com/developmentseed/multistore/commit/662314b3cf6251fc1b7fdb135bdeff367a689322))

## [0.7.2](https://github.com/developmentseed/multistore/compare/v0.7.1...v0.7.2) (2026-07-28)


### Bug Fixes

* **oidc-provider:** never block a caller on another's credential renewal ([#133](https://github.com/developmentseed/multistore/issues/133)) ([11a5556](https://github.com/developmentseed/multistore/commit/11a5556c910209a91284eaeef5421f7d726ea998))

## [0.7.1](https://github.com/developmentseed/multistore/compare/v0.7.0...v0.7.1) (2026-07-27)


### Bug Fixes

* **copy:** authorize a versioned copy-source against its version ([#129](https://github.com/developmentseed/multistore/issues/129)) ([8261ebe](https://github.com/developmentseed/multistore/commit/8261ebef3f2a984c68c576f552ede3201acdaa82))
* **copy:** resolve CopyObject sources on path-mapped and OIDC deployments ([#128](https://github.com/developmentseed/multistore/issues/128)) ([d2f56e6](https://github.com/developmentseed/multistore/commit/d2f56e6b5c7cda018749cc1d301760993e6bcde6))

## [0.7.0](https://github.com/developmentseed/multistore/compare/v0.6.4...v0.7.0) (2026-07-22)


### Features

* enforce conditional-write preconditions on PutObject ([#122](https://github.com/developmentseed/multistore/issues/122)) ([f5ff9a8](https://github.com/developmentseed/multistore/commit/f5ff9a897268c0e44c327385410472b363351221))
* implement same-store CopyObject (x-amz-copy-source) ([#121](https://github.com/developmentseed/multistore/issues/121)) ([02a79b0](https://github.com/developmentseed/multistore/commit/02a79b016fe8b7d4a91ea534846d2ecbb055b8f5))
* **sts:** accept AssumeRoleWithWebIdentity params from form-encoded POST bodies ([#112](https://github.com/developmentseed/multistore/issues/112)) ([c135b95](https://github.com/developmentseed/multistore/commit/c135b9593fe35242e1876e3c2839250d03dfa34c))
* upgrade object_store to 0.14, reqwest to 0.13, unpin worker ([#114](https://github.com/developmentseed/multistore/issues/114)) ([c5254b4](https://github.com/developmentseed/multistore/commit/c5254b4b17d02fb5c28f086ade2a444e4a247908))

## [0.6.4](https://github.com/developmentseed/multistore/compare/v0.6.3...v0.6.4) (2026-07-10)


### Bug Fixes

* **ci:** gate smoke tests on a secrets-dependent readiness probe ([#107](https://github.com/developmentseed/multistore/issues/107)) ([7f8823a](https://github.com/developmentseed/multistore/commit/7f8823a7905d57ffe41025cc732c0e1897dc526c))
* **core:** byte-faithful, consistently validated object keys across all backend paths ([#108](https://github.com/developmentseed/multistore/issues/108)) ([094f64c](https://github.com/developmentseed/multistore/commit/094f64c72c181078c84d02e26cd36029025c1fc7))
* **core:** percent-encode object keys in raw-signed backend URLs ([#105](https://github.com/developmentseed/multistore/issues/105)) ([c03d7a4](https://github.com/developmentseed/multistore/commit/c03d7a49358cd2d463d09c036588d1ab3c3505b4))
* **deps:** upgrade quick-xml to 0.41 for RUSTSEC-2026-0194/0195 ([#106](https://github.com/developmentseed/multistore/issues/106)) ([5beb307](https://github.com/developmentseed/multistore/commit/5beb30788f23bb59ffe62bc5ebd0391a3f235388))

## [0.6.3](https://github.com/developmentseed/multistore/compare/v0.6.2...v0.6.3) (2026-07-01)


### Bug Fixes

* bound buffered-op body size and fail closed on classifier over-match ([#102](https://github.com/developmentseed/multistore/issues/102)) ([06ac75b](https://github.com/developmentseed/multistore/commit/06ac75b49c8429ec738fc2f48314a81cd9a8d402))
* **cf-workers:** sign the encoded request path; harden the signing-path contract ([#103](https://github.com/developmentseed/multistore/issues/103)) ([43a1781](https://github.com/developmentseed/multistore/commit/43a1781caca6f4997b9595cd4604d8971d398c45))
* eliminate cross-request body I/O on multipart & batch-delete writes ([#100](https://github.com/developmentseed/multistore/issues/100)) ([60b4278](https://github.com/developmentseed/multistore/commit/60b4278f07bd2745e0be19c23c9260f9366a6c9c))

## [0.6.2](https://github.com/developmentseed/multistore/compare/v0.6.1...v0.6.2) (2026-06-27)


### Bug Fixes

* **cf-workers:** bypass Cloudflare cache for HEAD subrequests ([#95](https://github.com/developmentseed/multistore/issues/95)) ([973bff7](https://github.com/developmentseed/multistore/commit/973bff70b2ffb59fc7bf825a267359e660b66ad1))

## [0.6.1](https://github.com/developmentseed/multistore/compare/v0.6.0...v0.6.1) (2026-06-26)


### Bug Fixes

* **proxy:** stream-resign aws-chunked uploads instead of decoding ([#92](https://github.com/developmentseed/multistore/issues/92)) ([55d17c0](https://github.com/developmentseed/multistore/commit/55d17c019ba636bb7c75e0cfc5d296d69d630c18))

## [0.6.0](https://github.com/developmentseed/multistore/compare/v0.5.1...v0.6.0) (2026-06-25)


### ⚠ BREAKING CHANGES

* RoleConfig.required_audience renamed to required_audiences. Code constructing RoleConfig must update the field; serialized configs using `required_audience` continue to work.

### Features

* accept multiple audiences for STS role validation ([#90](https://github.com/developmentseed/multistore/issues/90)) ([1fb09fa](https://github.com/developmentseed/multistore/commit/1fb09facf13c2822f59955734a7c5bbd76cc5b51))
* data edit operations — batch delete, copy rejection, wider write headers ([#88](https://github.com/developmentseed/multistore/issues/88)) ([55e3a32](https://github.com/developmentseed/multistore/commit/55e3a32277ce707fed2b3825e28a0bd4f988c891))


### Miscellaneous Chores

* release 0.6.0 ([072544d](https://github.com/developmentseed/multistore/commit/072544d57759dc94e6c6c0b30cd8fef68f7ec523))

## [0.5.1](https://github.com/developmentseed/multistore/compare/v0.5.0...v0.5.1) (2026-06-23)


### Features

* **oidc-provider:** name STS session after the connection subject ([#83](https://github.com/developmentseed/multistore/issues/83)) ([9ce4560](https://github.com/developmentseed/multistore/commit/9ce4560c42bbe2d90209176945e5dacb97f54492))


### Bug Fixes

* **ci:** give production its own OIDC issuer so federation works ([#85](https://github.com/developmentseed/multistore/issues/85)) ([6a60c36](https://github.com/developmentseed/multistore/commit/6a60c3624b48bfbab1404b54a0e36a8f6ab28a9a))
* **deps:** bump quinn-proto to 0.11.15 (RUSTSEC-2026-0185) ([#87](https://github.com/developmentseed/multistore/issues/87)) ([2e9c54e](https://github.com/developmentseed/multistore/commit/2e9c54e049d616b7443cbbd66fa69473a73effd5))


### Miscellaneous Chores

* release 0.5.1 ([7e797b1](https://github.com/developmentseed/multistore/commit/7e797b16c75dbd6bdd8d225bebebdc57fe47abb6))

## [0.5.0](https://github.com/developmentseed/multistore/compare/v0.4.0...v0.5.0) (2026-06-20)


### Features

* **backend-federation:** outbound OIDC→backend STS exchange (oidc-provider delegates to it) ([#57](https://github.com/developmentseed/multistore/issues/57)) ([40fb24c](https://github.com/developmentseed/multistore/commit/40fb24c75c5fd0949cf2d84eecb3896b31293a2c))
* **cache:** shared single-flight credential cache, wired into OIDC backend auth ([#61](https://github.com/developmentseed/multistore/issues/61)) ([ddbc09c](https://github.com/developmentseed/multistore/commit/ddbc09c8ea8c08f4ba0ea5cdf3ca46d602e2a67c))
* **oidc-provider:** make OidcCredentialProvider cheaply cloneable (shareable warm cache) ([#69](https://github.com/developmentseed/multistore/issues/69)) ([d6f13f1](https://github.com/developmentseed/multistore/commit/d6f13f1448877e1b5e07630df29395254b0de5e6))


### Bug Fixes

* **oidc-provider:** surface federation failures as actionable errors, not opaque 500s ([#66](https://github.com/developmentseed/multistore/issues/66)) ([0422288](https://github.com/developmentseed/multistore/commit/04222889124514e9275bfae6bb86bb91329dca9b))
* **smoke:** default FEDERATION_TEST_KEY when repo var is empty ([#63](https://github.com/developmentseed/multistore/issues/63)) ([2c00a04](https://github.com/developmentseed/multistore/commit/2c00a041edcdb8df7cee368a294fcef32852eb3a))

## [0.4.0](https://github.com/developmentseed/multistore/compare/v0.3.1...v0.4.0) (2026-05-21)


### Features

* **auth:** rewritten path support ([#34](https://github.com/developmentseed/multistore/issues/34)) ([0d7799a](https://github.com/developmentseed/multistore/commit/0d7799a21575ba3c67fc5da2aabf80793163a03b))
* **cf-workers:** add RequestParts for ergonomic request extraction ([da8aca6](https://github.com/developmentseed/multistore/commit/da8aca61aab93b137f50a6bccf0014ca3924ce0d))
* **cf-workers:** simplify Cloudflare Workers runtime ergonomics ([#47](https://github.com/developmentseed/multistore/issues/47)) ([b537eec](https://github.com/developmentseed/multistore/commit/b537eecd127262d37a532153c84381fd8fa1643f))
* **core:** add User-Agent header to outbound backend requests ([#20](https://github.com/developmentseed/multistore/issues/20)) ([2a9a5f2](https://github.com/developmentseed/multistore/commit/2a9a5f2cb6f2211e4953a0bcebbcf2a65180d5fe))
* **oidc:** support multiple signing keys ([#26](https://github.com/developmentseed/multistore/issues/26)) ([ead26d8](https://github.com/developmentseed/multistore/commit/ead26d8a5e5290492ed8b3fd93a4b9573ff03d64))
* **sts:** enable custom STS endpoint URL ([#32](https://github.com/developmentseed/multistore/issues/32)) ([ff12fe3](https://github.com/developmentseed/multistore/commit/ff12fe37ea38f1da9d96d98e7412cc46ffbecef8))


### Performance Improvements

* support cloning JwksCache ([#46](https://github.com/developmentseed/multistore/issues/46)) ([c89dc8b](https://github.com/developmentseed/multistore/commit/c89dc8b2965ad9e9699e107a8c7457c6a527f6de))

## [0.3.1](https://github.com/developmentseed/multistore/compare/v0.3.0...v0.3.1) (2026-03-31)


### Bug Fixes

* directory marker support ([#22](https://github.com/developmentseed/multistore/issues/22)) ([7e7b487](https://github.com/developmentseed/multistore/commit/7e7b48724c4329009156a50a6c796cdcae95f165))

## [0.3.0](https://github.com/developmentseed/multistore/compare/v0.2.0...v0.3.0) (2026-03-24)


### Features

* **cf-workers:** streamline response handling and header conversion ([80f8543](https://github.com/developmentseed/multistore/commit/80f8543122a43367f1341329eb7d57104692bcb3))
* **core:** support ListObjectsV1 ([1d61dfc](https://github.com/developmentseed/multistore/commit/1d61dfc401110776e53be80ace1dfd0bf2bb793c))
* **path-mapping:** add more convenience tooling ([9c4f5bb](https://github.com/developmentseed/multistore/commit/9c4f5bbb84d903845f50af059efcc55288a788b9))


### Bug Fixes

* **cf-workers:** disable retry on buckets to avoid WASM panic ([804b0bb](https://github.com/developmentseed/multistore/commit/804b0bb9903b3c958f0f50f78de53fe934270ce9))
* **core:** support custom backend response headers ([a5c5b9f](https://github.com/developmentseed/multistore/commit/a5c5b9f794fd113b66df11d0302c0490b02b6160))

## [0.2.0](https://github.com/developmentseed/multistore/compare/multistore-v0.1.1...multistore-v0.2.0) (2026-03-19)


### Features

* add display_name field to ResolvedBucket ([263d324](https://github.com/developmentseed/multistore/commit/263d324fe417a9bb9a4d04fcac9b029688d7be19))
* add metering middleware ([20395f7](https://github.com/developmentseed/multistore/commit/20395f74def521b4ee74260e8cc8e399e81be25c))
* add metering middleware ([73c2d2c](https://github.com/developmentseed/multistore/commit/73c2d2cdc9dd28606b2da0e4217e222881c05600))
* add OidcDiscoveryRouteHandler for .well-known endpoints ([d5f01a0](https://github.com/developmentseed/multistore/commit/d5f01a0e9b52ce92e9c309f03b48c99adc3ef11a))
* add RouteHandler trait and RequestInfo for pluggable pre-dispatch routing ([1db06a8](https://github.com/developmentseed/multistore/commit/1db06a873b4af645082899520c14439d5b419202))
* add StsRouteHandler for AssumeRoleWithWebIdentity interception ([c6d6d66](https://github.com/developmentseed/multistore/commit/c6d6d66fb908d8471f0e607b1f8ded10b916f30e))
* **cf-workers:** add azure/gcp feature flags for StoreBuilder variants ([61aa2f5](https://github.com/developmentseed/multistore/commit/61aa2f53e4ba6c9ec28c061ed7d1ec7b86e6e6a2))
* **core:** support percent encoding ([8c69f11](https://github.com/developmentseed/multistore/commit/8c69f118ac71bf088e305d9c9e5db825dc303dcc))
* create multistore-cf-workers crate with reusable Workers adapters ([73c79b5](https://github.com/developmentseed/multistore/commit/73c79b582d88334fb7a65970905aaa6bda4b3f57))
* create multistore-path-mapping crate for hierarchical path routing ([19d6626](https://github.com/developmentseed/multistore/commit/19d66268b8d038eae403f51ebb9ca869f4d194ae))
* get-object ([#4](https://github.com/developmentseed/multistore/issues/4)) ([9f3d8e8](https://github.com/developmentseed/multistore/commit/9f3d8e85ce97a265907e4473401b94829258c992))
* support pagination on bucket list ([017f22d](https://github.com/developmentseed/multistore/commit/017f22d531d6a54e90f2d560fe46b2b1aebce6ea))
* support range requests ([4053c5f](https://github.com/developmentseed/multistore/commit/4053c5f8ae6cf5089c863018ac575ba2caba8e25))
* **workers:** add rate-limiting ([47a5973](https://github.com/developmentseed/multistore/commit/47a5973856f8a4c46167951ce439fe2abf65be59))


### Bug Fixes

* add default allowed roles ([35dd823](https://github.com/developmentseed/multistore/commit/35dd82352e7f14fb8f87c71e98862f737cb96a07))
* apply ListRewrite.add_prefix to Prefix element and fix double-slash in rewrite_key ([3ba9890](https://github.com/developmentseed/multistore/commit/3ba98907a0eea206741afe85c4c042281630709e))
* **ci:** add --cwd to wrangler commands and fix step reference ([a250cf2](https://github.com/developmentseed/multistore/commit/a250cf2efd0ae0d32a36132c935fec9b1fcce5bf))
* **ci:** let wrangler output stream directly ([f98780e](https://github.com/developmentseed/multistore/commit/f98780e55380086dae3e2e3ec83bfa34187a0c11))
* **ci:** pass CLOUDFLARE_ACCOUNT_ID as secret to reusable workflow ([c2ff2a7](https://github.com/developmentseed/multistore/commit/c2ff2a7b70b304e4b99c3b41aa3b45d0332a12bc))
* correct endpoint ([0d9fd27](https://github.com/developmentseed/multistore/commit/0d9fd27a9f3e55055a1a3723f55a528e9e974cce))
* correct STS endpoint ([3f6b2be](https://github.com/developmentseed/multistore/commit/3f6b2be6f868957fd6d2b19536ae43a2aae6a990))
* ensure cloudflare streams data properly ([19053b2](https://github.com/developmentseed/multistore/commit/19053b29ecc41896f05bd062713f36927289d57d))
* handle Azure and GCS URLs in UnsignedUrlSigner ([3af3845](https://github.com/developmentseed/multistore/commit/3af3845c900843e073dca031a8f15bbe692a1089))
* match S3 ListObjectsV2 delimiter behavior ([ad0acfb](https://github.com/developmentseed/multistore/commit/ad0acfbe953f1ca9dc57c9f2a5b53844143e969f))
* pin worker version ([2752efb](https://github.com/developmentseed/multistore/commit/2752efb7e6cea5b74a6f399e4e025b525f4124dd))
* **rate-limit:** ensure middleware runs before bucket resolution ([b15cd64](https://github.com/developmentseed/multistore/commit/b15cd64664e195c6ed39e3cc8673c62dcd7d4f25))
* support range HEAD requests ([758c44c](https://github.com/developmentseed/multistore/commit/758c44c13cc59a9f9ee6381b3d6b0573fa084c55))
* **workers:** support multipart downloads ([7e4c313](https://github.com/developmentseed/multistore/commit/7e4c313e693d02c4b9adfaa36c82f3851504c41c))
* **workers:** us sqlite durable object storage ([65b7101](https://github.com/developmentseed/multistore/commit/65b71017691d868037815ca8f284bddc6e1c80d8))


### Performance Improvements

* use Cow&lt;BucketConfig&gt; in OidcBackendAuth to avoid per-request clones ([4dff450](https://github.com/developmentseed/multistore/commit/4dff4509a87524ce5eb3d3154de6dfa8c39b9256))
