# Changelog

## [1.17.0](https://github.com/gmrtd/gmrtd/compare/v1.16.0...v1.17.0) (2026-12-30)


### Features

* **csca:** update to latest NL CSCA master-list, dated 21/12/2026 (fixes [#690](https://github.com/gmrtd/gmrtd/issues/690)) ([#691](https://github.com/gmrtd/gmrtd/issues/691)) ([62223b5](https://github.com/gmrtd/gmrtd/commit/62223b53c882a7de0169acb99e1a24fcd761f520))

## [1.16.0](https://github.com/gmrtd/gmrtd/compare/v1.15.0...v1.16.0) (2026-12-30)


### Features

* detect documents signed with a known compromised key ([#687](https://github.com/gmrtd/gmrtd/issues/687)) ([e44e13d](https://github.com/gmrtd/gmrtd/commit/e44e13dfa38c6bf9b89ca9bbf9d85bf86ae24574))

## [1.15.0](https://github.com/gmrtd/gmrtd/compare/v1.14.0...v1.15.0) (2026-12-25)


### Features

* **mobile:** ship one Android AAR for 32-bit and 16 KB 64-bit ABIs ([#681](https://github.com/gmrtd/gmrtd/issues/681)) ([f5477b3](https://github.com/gmrtd/gmrtd/commit/f5477b364751c4dc628b1f0600a7db7ced4aa977))


### Bug Fixes

* **mobile:** find the NDK's llvm-readelf when verifying the Android AAR ([#683](https://github.com/gmrtd/gmrtd/issues/683)) ([a9a2b3b](https://github.com/gmrtd/gmrtd/commit/a9a2b3b56f7283318d7e25520b91126f65c8e901))

## [1.14.0](https://github.com/gmrtd/gmrtd/compare/v1.13.0...v1.14.0) (2026-12-24)


### Features

* **activeauth:** use the hash declared in DG14 for ECDSA ([#679](https://github.com/gmrtd/gmrtd/issues/679)) ([fdbfe05](https://github.com/gmrtd/gmrtd/commit/fdbfe05d83b143521a7f1644486ae4210689e6b7))

## [1.13.0](https://github.com/gmrtd/gmrtd/compare/v1.12.1...v1.13.0) (2026-12-23)


### Features

* add cryptoutils.Curve and move off the deprecated crypto/elliptic API ([#674](https://github.com/gmrtd/gmrtd/issues/674)) ([4602562](https://github.com/gmrtd/gmrtd/commit/4602562b382e5f56cac3a949810baaf276ff58ce))

## [1.12.1](https://github.com/gmrtd/gmrtd/compare/v1.12.0...v1.12.1) (2026-12-23)


### Bug Fixes

* replace the Brainpool dependency with an in-repo implementation ([#669](https://github.com/gmrtd/gmrtd/issues/669)) ([ef3e9eb](https://github.com/gmrtd/gmrtd/commit/ef3e9ebddcd3a6eb560b15420c5bdaa7cf355d73))

## [1.12.0](https://github.com/gmrtd/gmrtd/compare/v1.11.10...v1.12.0) (2026-12-21)


### Features

* **csca:** update to latest DE CSCA master-list, dated 03/12/2026 ([#666](https://github.com/gmrtd/gmrtd/issues/666)) ([b9dcde6](https://github.com/gmrtd/gmrtd/commit/b9dcde639c4e43af6eee08fb311eb242ccf1a499))

## [1.11.10](https://github.com/gmrtd/gmrtd/compare/v1.11.9...v1.11.10) (2026-12-19)


### Bug Fixes

* bound the cost of verifying and summarising signed data ([#661](https://github.com/gmrtd/gmrtd/issues/661)) ([139fc53](https://github.com/gmrtd/gmrtd/commit/139fc53ea81044c43f837ba8030891a4923ddead))
* remove the ECDSA curve retry and bound costs of hostile input ([#662](https://github.com/gmrtd/gmrtd/issues/662)) ([4857ea1](https://github.com/gmrtd/gmrtd/commit/4857ea138048fd176b9394c7a047bb584041ab96))

## [1.11.9](https://github.com/gmrtd/gmrtd/compare/v1.11.8...v1.11.9) (2026-12-18)


### Bug Fixes

* **chipauth:** send key ID 0 as 00 and refuse negative key IDs ([#658](https://github.com/gmrtd/gmrtd/issues/658)) ([c2f297e](https://github.com/gmrtd/gmrtd/commit/c2f297edb258b1be5f7c2612f467b4d1f9809afe))

## [1.11.8](https://github.com/gmrtd/gmrtd/compare/v1.11.7...v1.11.8) (2026-12-16)


### Bug Fixes

* **chipauth:** don't report a broken MSE:Set KAT fallback as a refusal ([#656](https://github.com/gmrtd/gmrtd/issues/656)) ([ad65cce](https://github.com/gmrtd/gmrtd/commit/ad65cce0e6d54690c056251d0832a12a61cb89ef))
* **chipauth:** fall back to MSE:Set KAT when a 3DES chip refuses MSE:Set AT ([#653](https://github.com/gmrtd/gmrtd/issues/653)) ([e7f3b59](https://github.com/gmrtd/gmrtd/commit/e7f3b5954935e60629df38b4b50ae4aebb5fdf2e))

## [1.11.7](https://github.com/gmrtd/gmrtd/compare/v1.11.6...v1.11.7) (2026-12-14)


### Bug Fixes

* **reader:** stop clones hiding PACE-CAM from RequireAuthenticDocument ([#648](https://github.com/gmrtd/gmrtd/issues/648)) ([d40eb4f](https://github.com/gmrtd/gmrtd/commit/d40eb4ff3c3c88f0417b81a73f631566c32c57f2))

## [1.11.6](https://github.com/gmrtd/gmrtd/compare/v1.11.5...v1.11.6) (2026-12-12)


### Bug Fixes

* don't trust documents missing data groups that EF.SOD lists ([#649](https://github.com/gmrtd/gmrtd/issues/649)) ([1ef2055](https://github.com/gmrtd/gmrtd/commit/1ef2055468b28d240d501cd5b8508ccf1b920d0d))

## [1.11.5](https://github.com/gmrtd/gmrtd/compare/v1.11.4...v1.11.5) (2026-12-12)


### Bug Fixes

* bound resource use in offline document verification ([#646](https://github.com/gmrtd/gmrtd/issues/646)) ([cf84c52](https://github.com/gmrtd/gmrtd/commit/cf84c521c927594085123464f28be3f78deafcdd))

## [1.11.4](https://github.com/gmrtd/gmrtd/compare/v1.11.3...v1.11.4) (2026-11-29)


### Bug Fixes

* allow mobile status callbacks to read completed results ([#642](https://github.com/gmrtd/gmrtd/issues/642)) ([2b2365e](https://github.com/gmrtd/gmrtd/commit/2b2365ef3ea47e4f8c7747601c08b97932109f80))
* enforce RSA-PSS signature parameters in CMS and certificates ([#640](https://github.com/gmrtd/gmrtd/issues/640)) ([83adcc1](https://github.com/gmrtd/gmrtd/commit/83adcc1233689fa35da614cfd49a7105ebecb110))
* omit trailing TLV payloads from decoder errors ([#641](https://github.com/gmrtd/gmrtd/issues/641)) ([60d4843](https://github.com/gmrtd/gmrtd/commit/60d484392a06de260676672e4f0d4450868f1864))
* reject Document Signer certificates that carry an extended key usage ([#638](https://github.com/gmrtd/gmrtd/issues/638)) ([6535911](https://github.com/gmrtd/gmrtd/commit/65359111bb0f58ee06f4c23db87e9d4f6a9980b4))
* use extended offsets for large LDS file reads ([#643](https://github.com/gmrtd/gmrtd/issues/643)) ([41862d7](https://github.com/gmrtd/gmrtd/commit/41862d739de8902911171339f81a0ceeba0ab221))

## [1.11.3](https://github.com/gmrtd/gmrtd/compare/v1.11.2...v1.11.3) (2026-11-28)


### Bug Fixes

* accept the Doc 9303 id-EFDIR arc and encode extended Lc correctly ([#635](https://github.com/gmrtd/gmrtd/issues/635)) ([7772561](https://github.com/gmrtd/gmrtd/commit/7772561b48aee5b07617eba3076ead0a0b094b3c))
* restore prior secure messaging when CA or PACE fails ([#633](https://github.com/gmrtd/gmrtd/issues/633)) ([cdfb0ae](https://github.com/gmrtd/gmrtd/commit/cdfb0ae568f61baab018920725b1594c9a581c82))

## [1.11.2](https://github.com/gmrtd/gmrtd/compare/v1.11.1...v1.11.2) (2026-11-27)


### Bug Fixes

* keep decrypted chip data out of ISO 9797 unpad errors ([#626](https://github.com/gmrtd/gmrtd/issues/626)) ([2579560](https://github.com/gmrtd/gmrtd/commit/2579560c94d9dfba41b0b4b77368fe1bd5d23c97))
* reject multi-byte counts and parameter IDs that could wrap ([#628](https://github.com/gmrtd/gmrtd/issues/628)) ([e9b0e04](https://github.com/gmrtd/gmrtd/commit/e9b0e04e7acb7218e098943a313fb65aa647d999))

## [1.11.1](https://github.com/gmrtd/gmrtd/compare/v1.11.0...v1.11.1) (2026-11-27)


### Bug Fixes

* verify each CMS signer at its own signing time ([#621](https://github.com/gmrtd/gmrtd/issues/621)) ([293e511](https://github.com/gmrtd/gmrtd/commit/293e511c534433f1c74bc64f2e8c951f2de09f5f))

## [1.11.0](https://github.com/gmrtd/gmrtd/compare/v1.10.3...v1.11.0) (2026-11-26)


### Features

* read every ISO 39794 face representation in DG2 ([#616](https://github.com/gmrtd/gmrtd/issues/616)) ([2c713ee](https://github.com/gmrtd/gmrtd/commit/2c713ee14c76351e9d0fc3d047fd55a95963950d))

## [1.10.3](https://github.com/gmrtd/gmrtd/compare/v1.10.2...v1.10.3) (2026-11-26)


### Bug Fixes

* correct DO85 framing and short NFC file reads ([#609](https://github.com/gmrtd/gmrtd/issues/609)) ([996954a](https://github.com/gmrtd/gmrtd/commit/996954a9fe8806be0e08cfb6ebda12127c894be6))
* keep the images from every DG2 biometric template ([#613](https://github.com/gmrtd/gmrtd/issues/613)) ([c78106a](https://github.com/gmrtd/gmrtd/commit/c78106a6cb9c2b6d6d429aa3096a9fa7b66be8b1))

## [1.10.2](https://github.com/gmrtd/gmrtd/compare/v1.10.1...v1.10.2) (2026-11-26)


### Bug Fixes

* bound DG11 and DG12 name processing ([#598](https://github.com/gmrtd/gmrtd/issues/598)) ([2379127](https://github.com/gmrtd/gmrtd/commit/237912763191b374f5a74ea98e33b6d3a524cb8b))
* bound offline CBOR verification inputs ([#604](https://github.com/gmrtd/gmrtd/issues/604)) ([af7b7a2](https://github.com/gmrtd/gmrtd/commit/af7b7a2876345081750fa6f022eef56dcba9aecf))
* check CardAccess against CardSecurity when DG14 is absent ([#603](https://github.com/gmrtd/gmrtd/issues/603)) ([dbb884f](https://github.com/gmrtd/gmrtd/commit/dbb884fccd5b0fe0c9456ab1679c81ff26eb32d8))
* omit authenticators from mismatch diagnostics ([#601](https://github.com/gmrtd/gmrtd/issues/601)) ([e4f5dd5](https://github.com/gmrtd/gmrtd/commit/e4f5dd511270da9143d84a343f73b881b5821f8f))
* reject invalid AA signatures for verifier challenges ([#600](https://github.com/gmrtd/gmrtd/issues/600)) ([8a78a03](https://github.com/gmrtd/gmrtd/commit/8a78a03a8913b7e2af6572720981020a8bb486ed))
* require EF.CardSecurity for PACE-CAM ([#599](https://github.com/gmrtd/gmrtd/issues/599)) ([75d1af1](https://github.com/gmrtd/gmrtd/commit/75d1af1a4c47edca6593687381d9ab5735648836))

## [1.10.1](https://github.com/gmrtd/gmrtd/compare/v1.10.0...v1.10.1) (2026-11-25)


### Bug Fixes

* name the signer cert in CMS signer validation errors ([#597](https://github.com/gmrtd/gmrtd/issues/597)) ([91f5ae3](https://github.com/gmrtd/gmrtd/commit/91f5ae37fec9fdc8fbcf898bcc094357598df4a2))
* reject duplicate data group numbers in EF.SOD ([#594](https://github.com/gmrtd/gmrtd/issues/594)) ([ccbd6f5](https://github.com/gmrtd/gmrtd/commit/ccbd6f59cf30580bb895dea26fb47f25b8d0e479))
* require authorized signers for CSCA master lists ([#596](https://github.com/gmrtd/gmrtd/issues/596)) ([e77047c](https://github.com/gmrtd/gmrtd/commit/e77047c52d417a81b74df5d96bcb93991f3add9c))
* require DG14 security infos for chip authentication evidence ([#592](https://github.com/gmrtd/gmrtd/issues/592)) ([d627e29](https://github.com/gmrtd/gmrtd/commit/d627e294c65bd6a9fe456c3db093398e8bee35ca))

## [1.10.0](https://github.com/gmrtd/gmrtd/compare/v1.9.1...v1.10.0) (2026-11-19)


### Features

* **mobile:** add Reader.LastReadError to classify ReadDocument failures ([ff8d275](https://github.com/gmrtd/gmrtd/commit/ff8d275de7838363a27921817fb344eac475a978))
* **mobile:** add Reader.LastReadError to classify ReadDocument failures ([#586](https://github.com/gmrtd/gmrtd/issues/586)) ([9519a23](https://github.com/gmrtd/gmrtd/commit/9519a2306e66686f79df45c3de1d319b7cd37585))


### Bug Fixes

* **reader:** fail closed when BAC fails ([#582](https://github.com/gmrtd/gmrtd/issues/582)) ([eeff067](https://github.com/gmrtd/gmrtd/commit/eeff0673c65b257131c8e287f72f05fad312947c))
* **reader:** wrap the PACE error in ErrNoSecureMessaging and fix its doc comment ([bc5a8a8](https://github.com/gmrtd/gmrtd/commit/bc5a8a82f03f9050327cc49b4d8fd38c4ccf2b48))
* **reader:** wrap the PACE error in ErrNoSecureMessaging and fix its doc comment ([#584](https://github.com/gmrtd/gmrtd/issues/584)) ([4d528d3](https://github.com/gmrtd/gmrtd/commit/4d528d3718817ecbb456094e2c5f6a9175988781))

## [1.9.1](https://github.com/gmrtd/gmrtd/compare/v1.9.0...v1.9.1) (2026-11-16)


### Bug Fixes

* **chipauth:** don't panic when a CA public key omits its KeyId ([1aa8f33](https://github.com/gmrtd/gmrtd/commit/1aa8f3392cd9f5945916bd36216f7bf57fb969cc))
* **chipauth:** don't panic when a CA public key omits its KeyId ([#580](https://github.com/gmrtd/gmrtd/issues/580)) ([04d8b27](https://github.com/gmrtd/gmrtd/commit/04d8b27545bfa9aabbae4b69285be5c5a9b504c9))

## [1.9.0](https://github.com/gmrtd/gmrtd/compare/v1.8.0...v1.9.0) (2026-11-11)


### Features

* **csca:** update to latest NL CSCA master-list, dated 09/11/2026 (fixes [#576](https://github.com/gmrtd/gmrtd/issues/576)) ([c1c2a91](https://github.com/gmrtd/gmrtd/commit/c1c2a914cdbe0bf40f3b1eb216bc987c2596a1d4))
* **csca:** update to latest NL CSCA master-list, dated 09/11/2026 (fixes [#576](https://github.com/gmrtd/gmrtd/issues/576)) ([#577](https://github.com/gmrtd/gmrtd/issues/577)) ([8e67afb](https://github.com/gmrtd/gmrtd/commit/8e67afbf0ca790e1fcccedf7a267164fdbf18587))

## [1.8.0](https://github.com/gmrtd/gmrtd/compare/v1.7.2...v1.8.0) (2026-11-01)


### Features

* **cms:** verify RFC 6211 CMSAlgorithmProtection signed attribute ([47bb028](https://github.com/gmrtd/gmrtd/commit/47bb0289f38c90761242dca98e6fbc4ed8ed8551)), closes [#15](https://github.com/gmrtd/gmrtd/issues/15)
* **cms:** verify RFC 6211 CMSAlgorithmProtection signed attribute ([#568](https://github.com/gmrtd/gmrtd/issues/568)) ([29a7f79](https://github.com/gmrtd/gmrtd/commit/29a7f79d92ae5faf877a6a7c2cf8b7c53a7a0c52))

## [1.7.2](https://github.com/gmrtd/gmrtd/compare/v1.7.1...v1.7.2) (2026-11-01)


### Bug Fixes

* **mrz:** only allow an unset ('&lt;') check digit for TD3 optional data ([#564](https://github.com/gmrtd/gmrtd/issues/564)) ([19d36e4](https://github.com/gmrtd/gmrtd/commit/19d36e4489c282649cfc8d776cb7a1276c849970))
* **mrz:** treat spaces as '&lt;' fillers in MrzDecode, as ConvertMrzToMrzi does ([#566](https://github.com/gmrtd/gmrtd/issues/566)) ([c303802](https://github.com/gmrtd/gmrtd/commit/c30380251844292a378f15335509be4a99f5b0be))
* **mrz:** treat spaces as '&lt;' fillers when deriving the MRZi from a scanned MRZ ([#562](https://github.com/gmrtd/gmrtd/issues/562)) ([558e35e](https://github.com/gmrtd/gmrtd/commit/558e35e551b3ed4ec94bfa46cea0a9aea70545bf))

## [1.7.1](https://github.com/gmrtd/gmrtd/compare/v1.7.0...v1.7.1) (2026-10-26)


### Bug Fixes

* bump go directive to 1.26.10 to pick up standard-library security fixes (fixes [#554](https://github.com/gmrtd/gmrtd/issues/554)) ([#555](https://github.com/gmrtd/gmrtd/issues/555)) ([59b3f1e](https://github.com/gmrtd/gmrtd/commit/59b3f1eeee1fcc44768cdaa040e3867df2ec2e60))

## [1.7.0](https://github.com/gmrtd/gmrtd/compare/v1.6.0...v1.7.0) (2026-10-25)


### Features

* **csca:** update to latest NL CSCA master-list, dated 20/10/2026 (fixes [#551](https://github.com/gmrtd/gmrtd/issues/551)) ([#552](https://github.com/gmrtd/gmrtd/issues/552)) ([a0a90e6](https://github.com/gmrtd/gmrtd/commit/a0a90e6d204d8a10208435f3edb7e3b0b06aca70))

## [1.6.0](https://github.com/gmrtd/gmrtd/compare/v1.5.2...v1.6.0) (2026-10-17)


### Features

* **document:** infer Singapore passport DOB century from the NRIC (fixes [#548](https://github.com/gmrtd/gmrtd/issues/548)) ([#547](https://github.com/gmrtd/gmrtd/issues/547)) ([f40880f](https://github.com/gmrtd/gmrtd/commit/f40880fa95b28458f2d66a97804b889e4a4d83a4))

## [1.5.2](https://github.com/gmrtd/gmrtd/compare/v1.5.1...v1.5.2) (2026-10-17)


### Bug Fixes

* **pace:** restart PACE from MSE:Set AT when the chip rejects an extended Le ([0d38573](https://github.com/gmrtd/gmrtd/commit/0d38573472d1f9ec570ee43dc0aeb5fb2a3a0f6b))
* **pace:** restart PACE from MSE:Set AT when the chip rejects an extended Le ([#545](https://github.com/gmrtd/gmrtd/issues/545)) ([f8df8cb](https://github.com/gmrtd/gmrtd/commit/f8df8cb4ac317a932f2966e134430ed5c357bd28))

## [1.5.1](https://github.com/gmrtd/gmrtd/compare/v1.5.0...v1.5.1) (2026-10-17)


### Bug Fixes

* **security:** remove the holder's personal data from debug logs and MRZ errors. Debug logs no longer include decrypted chip file contents or parsed DG11/DG12/DG16 details (only file ids, lengths and status words), and MRZ check-digit errors name the field instead of including its value, e.g. `document number check digit mismatch (Exp:7, Act:1)`. Follows on from 1.4.0's removal of passwords and key material from the logs (fixes [#542](https://github.com/gmrtd/gmrtd/issues/542)) ([#543](https://github.com/gmrtd/gmrtd/issues/543)) ([f222e10](https://github.com/gmrtd/gmrtd/commit/f222e1010135f542580c37252d97337c4dfeb6ab))

## [1.5.0](https://github.com/gmrtd/gmrtd/compare/v1.4.0...v1.5.0) (2026-10-17)


### Features

* **mobile:** expose the document rejected by `RequireAuthenticDocument`. gomobile drops a result returned alongside an error, so iOS and Android apps now get it from `Reader.RejectedDocument()`, e.g. to show the trust chain behind the rejection. It is `nil` after any other outcome, including a partial read ([#540](https://github.com/gmrtd/gmrtd/issues/540)) ([376d0cb](https://github.com/gmrtd/gmrtd/commit/376d0cbaaf04e5b69d970ca044008f0ad02e597d))

## [1.4.0](https://github.com/gmrtd/gmrtd/compare/v1.3.3...v1.4.0) (2026-10-17)


### ⚠ Behaviour change

* **verifier:** when `verifier` checks a serialised document, `VerifiedChipAuthStatus` no longer trusts the capturing reader's chip-authentication results by default. Chip Authentication and PACE-CAM now report `NONE`, because replayed CA/CAM evidence can't prove chip presence, and Active Authentication counts only when its signature is bound to the verifier's own challenge (`WithAAChallenge`, `-challenge` in `gmrtd-verify`). Callers that receive documents from a reader they trust can restore the previous behaviour with `WithTrustedSource()` (`-trusted-source` in `gmrtd-verify`, `Verifier.WithTrustedSource()` in `mobile`).


### Features

* **csca:** update to latest DE CSCA master-list, dated 01/10/2026 (fixes [#526](https://github.com/gmrtd/gmrtd/issues/526)) ([#527](https://github.com/gmrtd/gmrtd/issues/527)) ([f6f3287](https://github.com/gmrtd/gmrtd/commit/f6f3287105e6dc1e8557c9e433479f8b092af1d9))
* **document:** expose a readable passive authentication trust chain in DocumentSummary (fixes [#538](https://github.com/gmrtd/gmrtd/issues/538)) ([#539](https://github.com/gmrtd/gmrtd/issues/539)) ([d9ba2ae](https://github.com/gmrtd/gmrtd/commit/d9ba2aefa31193ae43f72f67d787b6fb6c2c27e6))
* **reader:** add RequireAuthenticDocument option to fail reads that aren't verifiably authentic (fixes [#525](https://github.com/gmrtd/gmrtd/issues/525)) ([#537](https://github.com/gmrtd/gmrtd/issues/537)) ([f719394](https://github.com/gmrtd/gmrtd/commit/f719394f71ea1549fc874158f5645ba8acc47537))
* **verifier:** only count offline chip-auth evidence that proves chip presence (fixes [#533](https://github.com/gmrtd/gmrtd/issues/533)) ([#534](https://github.com/gmrtd/gmrtd/issues/534)) ([60f6954](https://github.com/gmrtd/gmrtd/commit/60f6954a0e46a55dc12b311727251a975c1920b1))


### Bug Fixes

* **cryptoutils:** encode ECDH shared secrets at field size ([#524](https://github.com/gmrtd/gmrtd/issues/524)) ([fd6e2c5](https://github.com/gmrtd/gmrtd/commit/fd6e2c5990950f09499f634fd9e6eb9cd7790f63))
* **iso7816:** retry auth commands with short Le when chip rejects extended Le ([#536](https://github.com/gmrtd/gmrtd/issues/536)) ([47c90bf](https://github.com/gmrtd/gmrtd/commit/47c90bf4bdb03d32ea62801de99923aa99f5fe43))
* **pace:** select the best usable PACEInfo instead of only the top-weighted one (fixes [#529](https://github.com/gmrtd/gmrtd/issues/529)) ([#531](https://github.com/gmrtd/gmrtd/issues/531)) ([77b8b32](https://github.com/gmrtd/gmrtd/commit/77b8b326bb517502ec515f4e358478c4ca321602))
* **reader:** fall back to BAC when advertised PACE is not supported locally ([#523](https://github.com/gmrtd/gmrtd/issues/523)) ([086bda1](https://github.com/gmrtd/gmrtd/commit/086bda17c1f5f13f4f842d7338681032a5e5f491))
* remove passwords, password type and key material from debug logs (fixes [#530](https://github.com/gmrtd/gmrtd/issues/530)) ([#532](https://github.com/gmrtd/gmrtd/issues/532)) ([539b558](https://github.com/gmrtd/gmrtd/commit/539b558691235d7773d351308ad236ec1613f177))

## [1.3.3](https://github.com/gmrtd/gmrtd/compare/v1.3.2...v1.3.3) (2026-10-04)


### Bug Fixes

* log routine verification messages at debug level ([1473e75](https://github.com/gmrtd/gmrtd/commit/1473e75d85d1a393f564b7a6224719d78206e22e))
* log routine verification messages at debug level ([#517](https://github.com/gmrtd/gmrtd/issues/517)) ([02b31b0](https://github.com/gmrtd/gmrtd/commit/02b31b0dd7dbd0c35f830dd132ee3a3fd9b2caf6))

## [1.3.2](https://github.com/gmrtd/gmrtd/compare/v1.3.1...v1.3.2) (2026-09-29)


### Bug Fixes

* **iso3166:** don't resolve an empty alpha-3 code to the European Union (fixes [#514](https://github.com/gmrtd/gmrtd/issues/514)) ([99da5a6](https://github.com/gmrtd/gmrtd/commit/99da5a6d8fa9cf88b222bffa9dfd4436879f7caa))
* **iso3166:** don't resolve an empty alpha-3 code to the European Union (fixes [#514](https://github.com/gmrtd/gmrtd/issues/514)) ([#515](https://github.com/gmrtd/gmrtd/issues/515)) ([9396b7a](https://github.com/gmrtd/gmrtd/commit/9396b7a50ccd811322c38f4928c5d941a6ffa13b))

## [1.3.1](https://github.com/gmrtd/gmrtd/compare/v1.3.0...v1.3.1) (2026-09-29)


### Bug Fixes

* **iso3166:** add 39 missing ISO 3166-1 countries ([380cfd1](https://github.com/gmrtd/gmrtd/commit/380cfd16127cc715fec39c65826a6e2338f56545))
* **iso3166:** add 39 missing ISO 3166-1 countries ([#511](https://github.com/gmrtd/gmrtd/issues/511)) ([39f9009](https://github.com/gmrtd/gmrtd/commit/39f9009f5a18362b1de0686ec69cad27876a5113))

## [1.3.0](https://github.com/gmrtd/gmrtd/compare/v1.2.0...v1.3.0) (2026-09-28)


### Features

* **csca:** update to latest DE CSCA master-list, dated 19/08/2026 (fixes [#502](https://github.com/gmrtd/gmrtd/issues/502)) ([e4ffd5d](https://github.com/gmrtd/gmrtd/commit/e4ffd5d32ec6ea848e8209f8c357e3ed13872fbd))
* **csca:** update to latest DE CSCA master-list, dated 19/08/2026 (fixes [#502](https://github.com/gmrtd/gmrtd/issues/502)) ([#503](https://github.com/gmrtd/gmrtd/issues/503)) ([74e2c1f](https://github.com/gmrtd/gmrtd/commit/74e2c1fb97d3f9016dc436c67b967d3110a28287))
* **document:** add expired indicator to identity attributes ([842133d](https://github.com/gmrtd/gmrtd/commit/842133d2c82ae6914f9b1c3ee484a83124920926))
* **document:** add expired indicator to identity attributes ([#508](https://github.com/gmrtd/gmrtd/issues/508)) ([21952ba](https://github.com/gmrtd/gmrtd/commit/21952bab907cda3545301a70da77ac187fde8481))

## [1.2.0](https://github.com/gmrtd/gmrtd/compare/v1.1.5...v1.2.0) (2026-09-18)


### Features

* **cmd/gmrtd-csca:** add -country filter and -json output flags ([#483](https://github.com/gmrtd/gmrtd/issues/483)) ([a7c49d6](https://github.com/gmrtd/gmrtd/commit/a7c49d69c8347c5191bb8fd312e7c28c86e66d55))


### Bug Fixes

* **chipauth:** bound evidence.SmSsc before FillBytes to avoid a panic ([9a5aa0d](https://github.com/gmrtd/gmrtd/commit/9a5aa0d0a8794ca8df15e8a6aa768323d3c0a8e9))
* **tlv:** guard against panic when rendering untrusted OID bytes ([a561d37](https://github.com/gmrtd/gmrtd/commit/a561d379a10435af741416dce99a629aea361eb2))
* **utils:** bound BytesFromBuffer allocation to avoid unbounded-length DoS ([33aefae](https://github.com/gmrtd/gmrtd/commit/33aefae6f3777870378c154af0f9446526268cf6))

## [1.1.5](https://github.com/gmrtd/gmrtd/compare/v1.1.4...v1.1.5) (2026-08-27)


### Bug Fixes

* address quick-win SonarQube findings in cms.go ([#479](https://github.com/gmrtd/gmrtd/issues/479)) ([03e0ec2](https://github.com/gmrtd/gmrtd/commit/03e0ec28a8ddc5733e5ae8ca6c2f901619ed01f8))

## [1.1.4](https://github.com/gmrtd/gmrtd/compare/v1.1.3...v1.1.4) (2026-08-25)


### Bug Fixes

* **activeauth:** try all ICAO-permitted hashes for ECDSA AA ([#477](https://github.com/gmrtd/gmrtd/issues/477)) ([2068821](https://github.com/gmrtd/gmrtd/commit/206882148217822f88044bec1d9f0baf38e4492f))

## [1.1.3](https://github.com/gmrtd/gmrtd/compare/v1.1.2...v1.1.3) (2026-08-24)


### Bug Fixes

* **reader:** fail closed on PACE error unless BAC fallback opted in ([#446](https://github.com/gmrtd/gmrtd/issues/446)) ([1701e74](https://github.com/gmrtd/gmrtd/commit/1701e74a746a260a5e1707f0c5ef34e100feb32b))

## [1.1.2](https://github.com/gmrtd/gmrtd/compare/v1.1.1...v1.1.2) (2026-08-21)


### Bug Fixes

* sonar warning for debug.PrintStack() ([#474](https://github.com/gmrtd/gmrtd/issues/474)) ([6331c71](https://github.com/gmrtd/gmrtd/commit/6331c71fb02ea978efa44a7001048b6a30451da0))

## [1.1.1](https://github.com/gmrtd/gmrtd/compare/v1.1.0...v1.1.1) (2026-08-11)


### Bug Fixes

* go version bump to address ios crash ([#465](https://github.com/gmrtd/gmrtd/issues/465)) ([690f365](https://github.com/gmrtd/gmrtd/commit/690f365ad30c352dfe004a8261d840e70141d55a))

## [1.1.0](https://github.com/gmrtd/gmrtd/compare/v1.0.0...v1.1.0) (2026-08-10)


### Features

* add computed Age/PossibleAges to IdentityAttributes and HTML report (fixes [#462](https://github.com/gmrtd/gmrtd/issues/462)) ([#463](https://github.com/gmrtd/gmrtd/issues/463)) ([d0c37b2](https://github.com/gmrtd/gmrtd/commit/d0c37b275475ef6b950deabca636d3f288b873dc))


### Bug Fixes

* extended length fallback issue with Chinese passport (fixes [#457](https://github.com/gmrtd/gmrtd/issues/457)) ([#458](https://github.com/gmrtd/gmrtd/issues/458)) ([d645bb1](https://github.com/gmrtd/gmrtd/commit/d645bb17dbbe7a633ac57022d3cb7445518ca08b))
* Improve SelectMF robustness across passport vendors (fixes [#460](https://github.com/gmrtd/gmrtd/issues/460)) ([#461](https://github.com/gmrtd/gmrtd/issues/461)) ([2be14ef](https://github.com/gmrtd/gmrtd/commit/2be14efc0ddfc86fb26eb50eda06e6baebd049a5))

## [1.0.0](https://github.com/gmrtd/gmrtd/compare/v0.48.1...v1.0.0) (2026-07-30)


### ⚠ BREAKING CHANGES

* **reader:** report read progress as a typed status ([#449](https://github.com/gmrtd/gmrtd/issues/449))

### Features

* **reader:** report read progress as a typed status ([#449](https://github.com/gmrtd/gmrtd/issues/449)) ([147c2d5](https://github.com/gmrtd/gmrtd/commit/147c2d5dea9a418c299952f14a3410600db2c769))

## [0.48.1](https://github.com/gmrtd/gmrtd/compare/v0.48.0...v0.48.1) (2026-07-28)


### Bug Fixes

* **pace:** select the CAM chip authentication key by KeyId ([#447](https://github.com/gmrtd/gmrtd/issues/447)) ([33dc6de](https://github.com/gmrtd/gmrtd/commit/33dc6de38fd043cafafd9c710d1a5432416cf969))

## [0.48.0](https://github.com/gmrtd/gmrtd/compare/v0.47.6...v0.48.0) (2026-07-23)


### Features

* **csca:** update to latest NL CSCA master-list, dated 22/07/2026 (fixes [#443](https://github.com/gmrtd/gmrtd/issues/443)) ([#444](https://github.com/gmrtd/gmrtd/issues/444)) ([d2ada80](https://github.com/gmrtd/gmrtd/commit/d2ada809cef97b56b9642a4a7813b4627198e3d0))

## [0.47.6](https://github.com/gmrtd/gmrtd/compare/v0.47.5...v0.47.6) (2026-07-23)


### Bug Fixes

* **cms:** tolerant DS certificate selection for issuerAndSerial SODs … ([#441](https://github.com/gmrtd/gmrtd/issues/441)) ([632311e](https://github.com/gmrtd/gmrtd/commit/632311e627d36d3d9f5d0dfe1f30f879481b885c))

## [0.47.5](https://github.com/gmrtd/gmrtd/compare/v0.47.4...v0.47.5) (2026-07-21)


### Bug Fixes

* **makefile:** disabled async preempt for mobile builds ([#438](https://github.com/gmrtd/gmrtd/issues/438)) ([703d859](https://github.com/gmrtd/gmrtd/commit/703d85949e532fe56d07d9a838b45d0f0a08f074))

## [0.47.4](https://github.com/gmrtd/gmrtd/compare/v0.47.3...v0.47.4) (2026-07-21)


### Bug Fixes

* Concurrent use of Reader/Verifier corrupts Go heap (fatal error: bulkBarrierPreWrite) ([#434](https://github.com/gmrtd/gmrtd/issues/434)) ([15167b6](https://github.com/gmrtd/gmrtd/commit/15167b60824597e1e7cb27eadeb04c464a5157b0))

## [0.47.3](https://github.com/gmrtd/gmrtd/compare/v0.47.2...v0.47.3) (2026-07-20)


### Bug Fixes

* **document:** resolve DateOfExpiry to full 4-digit year in IdentityAttributes ([#431](https://github.com/gmrtd/gmrtd/issues/431)) ([07a2227](https://github.com/gmrtd/gmrtd/commit/07a22272de4be3d1cee02789fff9e647745df5b8))

## [0.47.2](https://github.com/gmrtd/gmrtd/compare/v0.47.1...v0.47.2) (2026-07-19)


### Bug Fixes

* **dg12:** json output, changed 'details' to 'documentDetails' ([#429](https://github.com/gmrtd/gmrtd/issues/429)) ([09f131f](https://github.com/gmrtd/gmrtd/commit/09f131febbd15e33af2a38fa45b35745d78ed275))
* trim empty strings from DG11 fields caused by leading/trailing/repeated filler chars ([#427](https://github.com/gmrtd/gmrtd/issues/427)) ([33582a6](https://github.com/gmrtd/gmrtd/commit/33582a6e8a3f12504f3900ef6b7697dce9c47abe))

## [0.47.1](https://github.com/gmrtd/gmrtd/compare/v0.47.0...v0.47.1) (2026-07-14)


### Bug Fixes

* accept legacy ICAO and Sdu (NL) ldsSecurityObject content-type OIDs ([#425](https://github.com/gmrtd/gmrtd/issues/425)) ([d48f112](https://github.com/gmrtd/gmrtd/commit/d48f11221de5f4ffdd19b2a648cadb8f24f1b6bd))

## [0.47.0](https://github.com/gmrtd/gmrtd/compare/v0.46.0...v0.47.0) (2026-07-13)


### Features

* add DocumentSummary; compute Summary on demand ([#422](https://github.com/gmrtd/gmrtd/issues/422)) ([8dfb6eb](https://github.com/gmrtd/gmrtd/commit/8dfb6ebb31e4f6e4c09d701edc03784418a14b0c))

## [0.46.0](https://github.com/gmrtd/gmrtd/compare/v0.45.0...v0.46.0) (2026-07-07)


### Features

* add sample-document generation for mobile bindings and gmrtd-reader CLI ([#418](https://github.com/gmrtd/gmrtd/issues/418)) ([fe7a838](https://github.com/gmrtd/gmrtd/commit/fe7a83865d3642ba95e2843933ad5fac089a1c69))

## [0.45.0](https://github.com/gmrtd/gmrtd/compare/v0.44.2...v0.45.0) (2026-07-06)


### Features

* decouple ApduLog from DocumentEx, pass it as a separate value ([#416](https://github.com/gmrtd/gmrtd/issues/416)) ([89ba49f](https://github.com/gmrtd/gmrtd/commit/89ba49f8ae6c72dfab030a57382ef799dd78d033))

## [0.44.2](https://github.com/gmrtd/gmrtd/compare/v0.44.1...v0.44.2) (2026-07-05)


### Bug Fixes

* **iso7816:** tolerate SW 6A87 in SelectMF for Ukrainian passports ([#414](https://github.com/gmrtd/gmrtd/issues/414)) ([f706fe0](https://github.com/gmrtd/gmrtd/commit/f706fe0e390959695892aee7d75b698c5902810c))
* **verifier:** close Passive-Auth completeness gap in offline/mobile verification path ([#412](https://github.com/gmrtd/gmrtd/issues/412)) ([106cb4f](https://github.com/gmrtd/gmrtd/commit/106cb4f04d20e7402c079e50cf7c1e27ededc505))

## [0.44.1](https://github.com/gmrtd/gmrtd/compare/v0.44.0...v0.44.1) (2026-07-04)


### Bug Fixes

* **iso7816:** graceful ReadFile fallback for passports with limited READ BINARY Le ([#410](https://github.com/gmrtd/gmrtd/issues/410)) ([44cc730](https://github.com/gmrtd/gmrtd/commit/44cc730b3004fceebbc54c174fcf2e8ce7b95ed6))

## [0.44.0](https://github.com/gmrtd/gmrtd/compare/v0.43.0...v0.44.0) (2026-06-29)


### Features

* **mrz:** add OCR-tolerant ConvertMrzToMrzi; optimise NewPasswordMrz ([#405](https://github.com/gmrtd/gmrtd/issues/405)) ([c1a1561](https://github.com/gmrtd/gmrtd/commit/c1a15616697926914851805fce343e2d6ba8dd14))

## [0.43.0](https://github.com/gmrtd/gmrtd/compare/v0.42.0...v0.43.0) (2026-06-28)


### Features

* add gmrtd-verify offline document verifier CLI ([#401](https://github.com/gmrtd/gmrtd/issues/401)) ([ea86baf](https://github.com/gmrtd/gmrtd/commit/ea86bafb47aff2830025e8d92f26c024937da23b))
* caller-supplied AA challenge with relay-attack nonce binding ([#397](https://github.com/gmrtd/gmrtd/issues/397)) ([8fa49a3](https://github.com/gmrtd/gmrtd/commit/8fa49a349362a6f435063a773b6096792645d1aa))

## [0.42.0](https://github.com/gmrtd/gmrtd/compare/v0.41.0...v0.42.0) (2026-06-28)


### Features

* Elevate Active Authentication (AA) to the highest priority among chip authentication protocols ([#394](https://github.com/gmrtd/gmrtd/issues/394)) ([bbf868f](https://github.com/gmrtd/gmrtd/commit/bbf868fe96989e0dc994a42620d9dd92978bd60f))

## [0.41.0](https://github.com/gmrtd/gmrtd/compare/v0.40.0...v0.41.0) (2026-06-27)


### Features

* **chipauth,pace:** capture terminal public keys and SSC in evidence; strengthen VerifyEvidence ([#387](https://github.com/gmrtd/gmrtd/issues/387)) ([cb21794](https://github.com/gmrtd/gmrtd/commit/cb21794bbec2128e62184632ebc4c81b6ba3a034))

## [0.40.0](https://github.com/gmrtd/gmrtd/compare/v0.39.0...v0.40.0) (2026-06-25)


### Features

* **verifier:** add offline document verification and DocumentEx CBOR serialisation ([#385](https://github.com/gmrtd/gmrtd/issues/385)) ([2dc6e58](https://github.com/gmrtd/gmrtd/commit/2dc6e58d7bf30e513059a5f30f077309df453331))

## [0.39.0](https://github.com/gmrtd/gmrtd/compare/v0.38.0...v0.39.0) (2026-06-24)


### Features

* **document:** move ApduLog from Session to DocumentEx ([#384](https://github.com/gmrtd/gmrtd/issues/384)) ([9f2860c](https://github.com/gmrtd/gmrtd/commit/9f2860c6b2b9cde54b4b1ffe32afed807a194b93))
* **session:** add CBOR serialization for chip auth evidence ([#381](https://github.com/gmrtd/gmrtd/issues/381)) ([f0f26c0](https://github.com/gmrtd/gmrtd/commit/f0f26c03b9fa3272a982197c424ff285b3e59085))


### Bug Fixes

* **gmrtd-reader:** update template for PACE-CAM and AA struct changes ([#383](https://github.com/gmrtd/gmrtd/issues/383)) ([ef06873](https://github.com/gmrtd/gmrtd/commit/ef06873939e304b5b61bed81a2e33e05d5ec19ca))

## [0.38.0](https://github.com/gmrtd/gmrtd/compare/v0.37.1...v0.38.0) (2026-06-23)


### Features

* **pace:** add PACE-CAM evidence for offline verification ([#379](https://github.com/gmrtd/gmrtd/issues/379)) ([ebba87b](https://github.com/gmrtd/gmrtd/commit/ebba87b375c1c1cb190cceb04f6118cf3d56b8d2))

## [0.37.1](https://github.com/gmrtd/gmrtd/compare/v0.37.0...v0.37.1) (2026-06-22)


### Bug Fixes

* **mobile:** Add Android 16 KB page-size compatible AAR ([#373](https://github.com/gmrtd/gmrtd/issues/373)) ([708ae22](https://github.com/gmrtd/gmrtd/commit/708ae22eff863721419183117493d91b2068aae7))

## [0.37.0](https://github.com/gmrtd/gmrtd/compare/v0.36.0...v0.37.0) (2026-06-19)


### Features

* **activeauth:** capture AA evidence and add offline VerifyEvidence ([#372](https://github.com/gmrtd/gmrtd/issues/372)) ([8f8355e](https://github.com/gmrtd/gmrtd/commit/8f8355eb624d05b1c75249b524f6b8b3a3cd8e34))
* **chipauth:** capture CA evidence and add offline VerifyEvidence ([#370](https://github.com/gmrtd/gmrtd/issues/370)) ([83429f5](https://github.com/gmrtd/gmrtd/commit/83429f54d5991f29975960a8e83fddbb1ea81676))

## [0.36.0](https://github.com/gmrtd/gmrtd/compare/v0.35.0...v0.36.0) (2026-06-16)


### Features

* **document:** add ToCbor/NewDocumentFromCbor for document export/import ([#365](https://github.com/gmrtd/gmrtd/issues/365)) ([369c129](https://github.com/gmrtd/gmrtd/commit/369c12929920601f93ca6a8cdf242127af8ebbb0))

## [0.35.0](https://github.com/gmrtd/gmrtd/compare/v0.34.0...v0.35.0) (2026-06-11)


### Features

* **cms:** update to latest NL CSCA master-list (2026-06-09) (fixes [#361](https://github.com/gmrtd/gmrtd/issues/361)) ([#362](https://github.com/gmrtd/gmrtd/issues/362)) ([b4f0b26](https://github.com/gmrtd/gmrtd/commit/b4f0b2662552c834538d20d8554df24efac6be9b))

## [0.34.0](https://github.com/gmrtd/gmrtd/compare/v0.33.0...v0.34.0) (2026-06-09)


### Features

* **cms:** display full Subject DN (RFC 4514) instead of CN in gmrtd-… ([#359](https://github.com/gmrtd/gmrtd/issues/359)) ([7b84cf3](https://github.com/gmrtd/gmrtd/commit/7b84cf3467b50b8605834c76a3fcfca8f76f684a))

## [0.33.0](https://github.com/gmrtd/gmrtd/compare/v0.32.11...v0.33.0) (2026-06-08)


### Features

* update DE CSCA Master-List (fixes [#355](https://github.com/gmrtd/gmrtd/issues/355)) ([#356](https://github.com/gmrtd/gmrtd/issues/356)) ([9ae5155](https://github.com/gmrtd/gmrtd/commit/9ae51558c5401082ceea294d7464ca5f5bbf2dd1))

## [0.32.11](https://github.com/gmrtd/gmrtd/compare/v0.32.10...v0.32.11) (2026-06-08)


### Bug Fixes

* **cms:** certificate selection fails when SI uses IssuerAndSerialNumber ([#353](https://github.com/gmrtd/gmrtd/issues/353)) ([cfd2102](https://github.com/gmrtd/gmrtd/commit/cfd2102c6d939f6a91b636a139240ac541d9ee23))

## [0.32.10](https://github.com/gmrtd/gmrtd/compare/v0.32.9...v0.32.10) (2026-06-06)


### Bug Fixes

* **security:** gate chip authenticity verdict on passive authentication ([#350](https://github.com/gmrtd/gmrtd/issues/350)) ([002afb7](https://github.com/gmrtd/gmrtd/commit/002afb76df541ec33908163a04b3c9c988ab6bd2))

## [0.32.9](https://github.com/gmrtd/gmrtd/compare/v0.32.8...v0.32.9) (2026-06-06)


### Bug Fixes

* **activeauth:** enforce minimum RSA modulus size (fixes [#346](https://github.com/gmrtd/gmrtd/issues/346)) ([#347](https://github.com/gmrtd/gmrtd/issues/347)) ([3d5a76a](https://github.com/gmrtd/gmrtd/commit/3d5a76abaf9628374a8d8c5359877a9ce6b13242))

## [0.32.8](https://github.com/gmrtd/gmrtd/compare/v0.32.7...v0.32.8) (2026-06-06)


### Bug Fixes

* **cms:** nil-deref panic in BySKI/ByIssuerCountry (fixes [#343](https://github.com/gmrtd/gmrtd/issues/343)) ([#344](https://github.com/gmrtd/gmrtd/issues/344)) ([1ba6f61](https://github.com/gmrtd/gmrtd/commit/1ba6f61e9a997cdb98437a30de6ecc68cd82029f))

## [0.32.7](https://github.com/gmrtd/gmrtd/compare/v0.32.6...v0.32.7) (2026-06-05)


### Bug Fixes

* **tlv:** tlv.Decode unbounded recursion and O(n²) buffer cloning  ([#341](https://github.com/gmrtd/gmrtd/issues/341)) ([5dbbe6e](https://github.com/gmrtd/gmrtd/commit/5dbbe6e30b5c9aa9ae62890bf1bba649a15a6f4d))

## [0.32.6](https://github.com/gmrtd/gmrtd/compare/v0.32.5...v0.32.6) (2026-06-03)


### Bug Fixes

* **tlv:** ParseLength panics on 32-bit builds when long-form length e… ([#338](https://github.com/gmrtd/gmrtd/issues/338)) ([dcd1b90](https://github.com/gmrtd/gmrtd/commit/dcd1b904512aa40a1c7e4bf689da323109f7e8a7))

## [0.32.5](https://github.com/gmrtd/gmrtd/compare/v0.32.4...v0.32.5) (2026-06-03)


### Bug Fixes

* **crypto-utils:** DecodeX962EcPoint returns nil instead of error ([#335](https://github.com/gmrtd/gmrtd/issues/335)) ([fff61a8](https://github.com/gmrtd/gmrtd/commit/fff61a835143e87278a1cfb27d669594a8b3557d))

## [0.32.4](https://github.com/gmrtd/gmrtd/compare/v0.32.3...v0.32.4) (2026-06-02)


### Bug Fixes

* **cms:** enforce sod/certificate validity (fixes [#329](https://github.com/gmrtd/gmrtd/issues/329)) ([#330](https://github.com/gmrtd/gmrtd/issues/330)) ([1b5c48c](https://github.com/gmrtd/gmrtd/commit/1b5c48cc3027f0700ede1bf3b6762f8509aae4ca))

## [0.32.3](https://github.com/gmrtd/gmrtd/compare/v0.32.2...v0.32.3) (2026-06-02)


### Bug Fixes

* **cms:** SOD/Cert validation enhancements (fixes [#326](https://github.com/gmrtd/gmrtd/issues/326)) ([#327](https://github.com/gmrtd/gmrtd/issues/327)) ([a41d338](https://github.com/gmrtd/gmrtd/commit/a41d338a0abda52a9cf8f9c813ef4768e2169c49))

## [0.32.2](https://github.com/gmrtd/gmrtd/compare/v0.32.1...v0.32.2) (2026-06-02)


### Bug Fixes

* **document:** unbounded count parsing for DG11/DG12 names (fixes [#323](https://github.com/gmrtd/gmrtd/issues/323)) ([#324](https://github.com/gmrtd/gmrtd/issues/324)) ([1ad42f6](https://github.com/gmrtd/gmrtd/commit/1ad42f60a128d740df9ab17c411eba8155c545d5))

## [0.32.1](https://github.com/gmrtd/gmrtd/compare/v0.32.0...v0.32.1) (2026-06-02)


### Bug Fixes

* **iso7816:** SM.Decode downgrade attack vuln (fixes [#320](https://github.com/gmrtd/gmrtd/issues/320)) ([#321](https://github.com/gmrtd/gmrtd/issues/321)) ([c949ef0](https://github.com/gmrtd/gmrtd/commit/c949ef02273ef84245908baf3d300b68900eebfd))

## [0.32.0](https://github.com/gmrtd/gmrtd/compare/v0.31.0...v0.32.0) (2026-05-24)


### Features

* add SkipImages option during NFC read ([#318](https://github.com/gmrtd/gmrtd/issues/318)) ([922c41f](https://github.com/gmrtd/gmrtd/commit/922c41f9722474f2d5c43eb9e0c2a704c822d842))

## [0.31.0](https://github.com/gmrtd/gmrtd/compare/v0.30.0...v0.31.0) (2026-05-23)


### Features

* **dg1:** added raw-mrz ([#316](https://github.com/gmrtd/gmrtd/issues/316)) ([bb7d1bd](https://github.com/gmrtd/gmrtd/commit/bb7d1bdb2ce88d1789c5732b21cc52a70f32d323))

## [0.30.0](https://github.com/gmrtd/gmrtd/compare/v0.29.0...v0.30.0) (2026-05-22)


### Features

* **mobile:** Add OidDesc for OID description lookup ([#313](https://github.com/gmrtd/gmrtd/issues/313)) ([050f82a](https://github.com/gmrtd/gmrtd/commit/050f82aa2a1e4e2d8a5302734e8d5d6f0e5118d6))

## [0.29.0](https://github.com/gmrtd/gmrtd/compare/v0.28.0...v0.29.0) (2026-05-21)


### Features

* **mobile:** add SkipPace ([#310](https://github.com/gmrtd/gmrtd/issues/310)) ([a308158](https://github.com/gmrtd/gmrtd/commit/a3081587b3940f5a5bf7f8c751f718fc47e2cb77))
* **mobile:** init CSCA master-list before ReadDocument ([#312](https://github.com/gmrtd/gmrtd/issues/312)) ([78fa0d2](https://github.com/gmrtd/gmrtd/commit/78fa0d2901fe3864144db06d8d7a5064311daad5))

## [0.28.0](https://github.com/gmrtd/gmrtd/compare/v0.27.3...v0.28.0) (2026-05-16)


### Features

* **mobile:** add CountryName helper ([#308](https://github.com/gmrtd/gmrtd/issues/308)) ([e2514df](https://github.com/gmrtd/gmrtd/commit/e2514df5a604f21a9ea5a132ea3316b5564dcc22))

## [0.27.3](https://github.com/gmrtd/gmrtd/compare/v0.27.2...v0.27.3) (2026-05-11)


### Bug Fixes

* add missing checkout for mobile artifact upload ([#304](https://github.com/gmrtd/gmrtd/issues/304)) ([bfe065c](https://github.com/gmrtd/gmrtd/commit/bfe065cf3d52222a130d9ab5d0b54ba321a206d0))

## [0.27.2](https://github.com/gmrtd/gmrtd/compare/v0.27.1...v0.27.2) (2026-05-11)


### Bug Fixes

* ci mobile release artifact creation ([#302](https://github.com/gmrtd/gmrtd/issues/302)) ([a45461d](https://github.com/gmrtd/gmrtd/commit/a45461daaf1ea1ab0caae67d4c105863bc945dd6))

## [0.27.1](https://github.com/gmrtd/gmrtd/compare/v0.27.0...v0.27.1) (2026-05-11)


### Bug Fixes

* test release artifacts ([#300](https://github.com/gmrtd/gmrtd/issues/300)) ([cb74bee](https://github.com/gmrtd/gmrtd/commit/cb74beec68923e02b8e2163a937ab23795f429dc))

## [0.27.0](https://github.com/gmrtd/gmrtd/compare/v0.26.0...v0.27.0) (2026-05-10)


### Features

* **csca:** update NL CSCA Master List (7/5/2026) ([#296](https://github.com/gmrtd/gmrtd/issues/296)) ([099d0fc](https://github.com/gmrtd/gmrtd/commit/099d0fc4d2e98d1c19821bfebaa1a5404ee32d16))

## [0.26.0](https://github.com/gmrtd/gmrtd/compare/v0.25.0...v0.26.0) (2026-05-10)


### Features

* **csca:** update to latest DE Master List (5/5/2026) ([#293](https://github.com/gmrtd/gmrtd/issues/293)) ([aee8204](https://github.com/gmrtd/gmrtd/commit/aee8204ad567a80445c26cfe872fb0a320a8b768))

## [0.25.0](https://github.com/gmrtd/gmrtd/compare/v0.24.0...v0.25.0) (2026-05-10)


### Features

* **csca:** CSCA utility (fixes [#289](https://github.com/gmrtd/gmrtd/issues/289)) ([#290](https://github.com/gmrtd/gmrtd/issues/290)) ([31f3b22](https://github.com/gmrtd/gmrtd/commit/31f3b22dfa2443b7aebaae3aaa2d9de2c432876c))

## [0.24.0](https://github.com/gmrtd/gmrtd/compare/v0.23.1...v0.24.0) (2026-05-03)


### Features

* **reader:** add summary to document session ([#283](https://github.com/gmrtd/gmrtd/issues/283)) ([1d57212](https://github.com/gmrtd/gmrtd/commit/1d57212f1662923f509a5004dcdc1ff34d191f40))

## [0.23.1](https://github.com/gmrtd/gmrtd/compare/v0.23.0...v0.23.1) (2026-05-01)


### Bug Fixes

* **secure-messaging:** prevent panic if protected status (tag99) is in… ([#274](https://github.com/gmrtd/gmrtd/issues/274)) ([62b27c5](https://github.com/gmrtd/gmrtd/commit/62b27c574ecaf3d862bad09c45ae3d1910490693))

## [0.23.0](https://github.com/gmrtd/gmrtd/compare/v0.22.1...v0.23.0) (2026-04-17)


### Features

* **csca:** update DE CSCA Master-List (fixes [#241](https://github.com/gmrtd/gmrtd/issues/241)) ([#242](https://github.com/gmrtd/gmrtd/issues/242)) ([3305b19](https://github.com/gmrtd/gmrtd/commit/3305b19806c190cb7fb4a2a2b83afda5b114fc02))

## [0.22.1](https://github.com/gmrtd/gmrtd/compare/v0.22.0...v0.22.1) (2026-04-08)


### Bug Fixes

* **reader:** EF.DIR read error on US passport (fixes [#226](https://github.com/gmrtd/gmrtd/issues/226)) ([#227](https://github.com/gmrtd/gmrtd/issues/227)) ([cd6f094](https://github.com/gmrtd/gmrtd/commit/cd6f094c93fe24b45f546295e2c5b174f67b9775))

## [0.22.0](https://github.com/gmrtd/gmrtd/compare/v0.21.0...v0.22.0) (2026-04-06)


### Features

* update NL CSCA master-list (fixes [#223](https://github.com/gmrtd/gmrtd/issues/223)) ([#224](https://github.com/gmrtd/gmrtd/issues/224)) ([ec03dae](https://github.com/gmrtd/gmrtd/commit/ec03daee0bb07e84dd5a87f21b29213a72fb5732))

## [0.21.0](https://github.com/gmrtd/gmrtd/compare/v0.20.1...v0.21.0) (2026-04-06)


### Features

* **cms:** Add EC curve fallback (fixes [#220](https://github.com/gmrtd/gmrtd/issues/220)) ([#221](https://github.com/gmrtd/gmrtd/issues/221)) ([32a8809](https://github.com/gmrtd/gmrtd/commit/32a8809a2c45094cac45bef8299c6f1b07f4ef03))

## [0.20.1](https://github.com/gmrtd/gmrtd/compare/v0.20.0...v0.20.1) (2026-03-29)


### Bug Fixes

* resolve incorrect warning about remaining bytes ([#209](https://github.com/gmrtd/gmrtd/issues/209)) ([e314c62](https://github.com/gmrtd/gmrtd/commit/e314c62864aebba027c9538c150a388547e5d797))

## [0.20.0](https://github.com/gmrtd/gmrtd/compare/v0.19.3...v0.20.0) (2026-03-28)


### Features

* update to latest NL CSCA master-list (march 2026) [fixes [#204](https://github.com/gmrtd/gmrtd/issues/204)] ([#205](https://github.com/gmrtd/gmrtd/issues/205)) ([dbaacf0](https://github.com/gmrtd/gmrtd/commit/dbaacf081eee04d8c82e455aa3598ad08916bd2e))

## [0.19.3](https://github.com/gmrtd/gmrtd/compare/v0.19.2...v0.19.3) (2026-03-09)


### Bug Fixes

* IsImage panics with malicious or malformed data [fixes [#198](https://github.com/gmrtd/gmrtd/issues/198)] ([#199](https://github.com/gmrtd/gmrtd/issues/199)) ([72164e7](https://github.com/gmrtd/gmrtd/commit/72164e7a33e1667c0bb476fca1e50e97e29292de))

## [0.19.2](https://github.com/gmrtd/gmrtd/compare/v0.19.1...v0.19.2) (2026-03-03)


### Bug Fixes

* **activeauth:** support DER-encoded ECDSA signatures for AA ([#188](https://github.com/gmrtd/gmrtd/issues/188)) ([43057ff](https://github.com/gmrtd/gmrtd/commit/43057ffc22c1f87a5f821e4a2833ddd764652a5c))

## [0.19.1](https://github.com/gmrtd/gmrtd/compare/v0.19.0...v0.19.1) (2026-03-02)


### Bug Fixes

* change TlvTag type to uint32 for Android builds ([#184](https://github.com/gmrtd/gmrtd/issues/184)) ([ae36932](https://github.com/gmrtd/gmrtd/commit/ae3693266737bed869371525eb3cf90ba32e970b))

## [0.19.0](https://github.com/gmrtd/gmrtd/compare/v0.18.0...v0.19.0) (2026-02-25)


### Features

* update NL CSCA master-list [fixes [#175](https://github.com/gmrtd/gmrtd/issues/175)] ([#176](https://github.com/gmrtd/gmrtd/issues/176)) ([73128bd](https://github.com/gmrtd/gmrtd/commit/73128bd7ed4b0dbb7095d7f066485d50bf678c78))

## [0.18.0](https://github.com/gmrtd/gmrtd/compare/v0.17.3...v0.18.0) (2026-02-01)


### Features

* **gmrtd-reader:** updated style for gmrtd-reader output ([#173](https://github.com/gmrtd/gmrtd/issues/173)) ([af3c7bb](https://github.com/gmrtd/gmrtd/commit/af3c7bb1a836f1ff65ff057b81ebbaa3a019f15c))

## [0.17.3](https://github.com/gmrtd/gmrtd/compare/v0.17.2...v0.17.3) (2026-01-31)


### Bug Fixes

* bump version for tlv hardening changes ([#170](https://github.com/gmrtd/gmrtd/issues/170)) ([967b798](https://github.com/gmrtd/gmrtd/commit/967b79895c6d765f4546b770725c11923812a194))

## [0.17.2](https://github.com/gmrtd/gmrtd/compare/v0.17.1...v0.17.2) (2026-01-26)


### Bug Fixes

* trigger patch release for v0.17.2 ([#165](https://github.com/gmrtd/gmrtd/issues/165)) ([03474d4](https://github.com/gmrtd/gmrtd/commit/03474d44c33c9bc59da9583c18e92be501e85f06))

## [0.17.1](https://github.com/gmrtd/gmrtd/compare/v0.17.0...v0.17.1) (2026-01-17)


### Bug Fixes

* incorrect OIDs and enhanced SecurityInfos UTs (fixes:[#161](https://github.com/gmrtd/gmrtd/issues/161)) ([#162](https://github.com/gmrtd/gmrtd/issues/162)) ([d8e393c](https://github.com/gmrtd/gmrtd/commit/d8e393c40b5d823aecce36ba07d380c31cb70d02))

## [0.17.0](https://github.com/gmrtd/gmrtd/compare/v0.16.0...v0.17.0) (2026-01-15)


### Features

* update DE CSCA master list (20260108) [fixes:[#157](https://github.com/gmrtd/gmrtd/issues/157)] ([#158](https://github.com/gmrtd/gmrtd/issues/158)) ([4c0e802](https://github.com/gmrtd/gmrtd/commit/4c0e802e349411b8dc9f7c037bd94802cbbd3a20))

## [0.16.0](https://github.com/gmrtd/gmrtd/compare/v0.15.3...v0.16.0) (2026-01-15)


### Features

* process other name(s) defined by '0xA0' tag ([#155](https://github.com/gmrtd/gmrtd/issues/155)) ([7d2bedd](https://github.com/gmrtd/gmrtd/commit/7d2beddf4d27fcabc4795966205ea52cca72175e))

## [0.15.3](https://github.com/gmrtd/gmrtd/compare/v0.15.2...v0.15.3) (2026-01-13)


### Bug Fixes

* alternative curves ([#153](https://github.com/gmrtd/gmrtd/issues/153)) ([5b92054](https://github.com/gmrtd/gmrtd/commit/5b920548a5bed6327988302bf3c6e1c7f83c00b5))

## [0.15.2](https://github.com/gmrtd/gmrtd/compare/v0.15.1...v0.15.2) (2026-01-07)


### Bug Fixes

* add version to mobile interface and cmd app ([#146](https://github.com/gmrtd/gmrtd/issues/146)) ([65916f4](https://github.com/gmrtd/gmrtd/commit/65916f4d60586ebd7db64d26323bb2ad5fbfd338))

## [0.15.1](https://github.com/gmrtd/gmrtd/compare/v0.15.0...v0.15.1) (2026-01-02)


### Bug Fixes

* country mappings for hong kong and hungary ([#140](https://github.com/gmrtd/gmrtd/issues/140)) ([56c089f](https://github.com/gmrtd/gmrtd/commit/56c089f902ad8ea57b1fe4ca0c859230eb19b2b8))

## [0.15.0](https://github.com/gmrtd/gmrtd/compare/v0.14.0...v0.15.0) (2025-12-31)


### Features

* update NL CSCA master list (dec 2025) (fixes [#136](https://github.com/gmrtd/gmrtd/issues/136)) ([#137](https://github.com/gmrtd/gmrtd/issues/137)) ([cd7da89](https://github.com/gmrtd/gmrtd/commit/cd7da899f7b476c6aa3e4ba5afe9a38054163fa4))

## [0.14.0](https://github.com/gmrtd/gmrtd/compare/v0.13.0...v0.14.0) (2025-12-17)


### Features

* update DE CSCA master list (fixes [#131](https://github.com/gmrtd/gmrtd/issues/131)) ([#132](https://github.com/gmrtd/gmrtd/issues/132)) ([ca29bdf](https://github.com/gmrtd/gmrtd/commit/ca29bdf44ac248caf457d1790c86b1ad2183a47c))

## [0.13.0](https://github.com/gmrtd/gmrtd/compare/v0.12.4...v0.13.0) (2025-11-30)


### Features

* separate dynamic data from static document ([#120](https://github.com/gmrtd/gmrtd/issues/120)) ([#121](https://github.com/gmrtd/gmrtd/issues/121)) ([7bdf361](https://github.com/gmrtd/gmrtd/commit/7bdf36181b8b2932ebc0bfa7c2096e62d41cd005))

## [0.12.4](https://github.com/gmrtd/gmrtd/compare/v0.12.3...v0.12.4) (2025-11-26)


### Bug Fixes

* **pace:** PACE error on older Ukrainian passports [fixes [#108](https://github.com/gmrtd/gmrtd/issues/108)] ([#109](https://github.com/gmrtd/gmrtd/issues/109)) ([9a73dcf](https://github.com/gmrtd/gmrtd/commit/9a73dcffb02940e547a6209a9b24aa7bd5109b06))

## [0.12.3](https://github.com/gmrtd/gmrtd/compare/v0.12.2...v0.12.3) (2025-11-25)


### Bug Fixes

* correct RSA signature verification for authentication ([#106](https://github.com/gmrtd/gmrtd/issues/106)) ([7694080](https://github.com/gmrtd/gmrtd/commit/7694080a08716f31b3a91333dc0f211098f110c3))

## [0.12.2](https://github.com/gmrtd/gmrtd/compare/v0.12.1...v0.12.2) (2025-11-20)


### Bug Fixes

* **cryptoutils:** preserve leading zeros in RSA public key decryption ([#104](https://github.com/gmrtd/gmrtd/issues/104)) ([e2e435d](https://github.com/gmrtd/gmrtd/commit/e2e435d3e7a5893638d3d29e2fca08dd53675f94))

## [0.12.1](https://github.com/gmrtd/gmrtd/compare/v0.12.0...v0.12.1) (2025-11-17)


### Bug Fixes

* [BUG] Fix for DG2 for GBR passports ([#102](https://github.com/gmrtd/gmrtd/issues/102)) ([83583bd](https://github.com/gmrtd/gmrtd/commit/83583bd6644f31e76c6a433000f61aea6943aeca))

## [0.12.0](https://github.com/gmrtd/gmrtd/compare/v0.11.1...v0.12.0) (2025-11-11)


### Features

* add support for Indonesia 2010 CSCA Series certificates ([#14](https://github.com/gmrtd/gmrtd/issues/14)) ([#97](https://github.com/gmrtd/gmrtd/issues/97)) ([defbabc](https://github.com/gmrtd/gmrtd/commit/defbabc30ec1b2426fe14f1a29f611387a20225c))

## [0.11.1](https://github.com/gmrtd/gmrtd/compare/v0.11.0...v0.11.1) (2025-11-11)


### Bug Fixes

* incomplete image detection ([#94](https://github.com/gmrtd/gmrtd/issues/94)) ([#95](https://github.com/gmrtd/gmrtd/issues/95)) ([2e6844d](https://github.com/gmrtd/gmrtd/commit/2e6844d6f0ce81f625d96aa6100517a6f40a7b72))

## [0.11.0](https://github.com/gmrtd/gmrtd/compare/v0.10.1...v0.11.0) (2025-10-25)


### Features

* update DE CSCA master list (fixes [#90](https://github.com/gmrtd/gmrtd/issues/90)) ([#91](https://github.com/gmrtd/gmrtd/issues/91)) ([f08ef19](https://github.com/gmrtd/gmrtd/commit/f08ef19902c291ee02308c4d73e0f7ce711f5d6e))

## [0.10.1](https://github.com/gmrtd/gmrtd/compare/v0.10.0...v0.10.1) (2025-09-28)


### Bug Fixes

* case insensitive country lookup ([#84](https://github.com/gmrtd/gmrtd/issues/84)) ([2b0abcc](https://github.com/gmrtd/gmrtd/commit/2b0abcc354a31f650a7ad9d8881c9cb16bbcbf50))

## [0.10.0](https://github.com/gmrtd/gmrtd/compare/v0.9.1...v0.10.0) (2025-09-28)


### Features

* align DG2 images with DG7 ([#82](https://github.com/gmrtd/gmrtd/issues/82)) ([73cb65b](https://github.com/gmrtd/gmrtd/commit/73cb65ba014cd8c1ec5b07472ac92e034fb18a43))

## [0.9.1](https://github.com/gmrtd/gmrtd/compare/v0.9.0...v0.9.1) (2025-09-27)


### Bug Fixes

* android library issues ([#77](https://github.com/gmrtd/gmrtd/issues/77)) ([5253e64](https://github.com/gmrtd/gmrtd/commit/5253e64ad29dbe74cb4693427026a3ea197452ac))

## [0.9.0](https://github.com/gmrtd/gmrtd/compare/v0.8.1...v0.9.0) (2025-09-24)


### Features

* moved JSON document retrieval to GetDocumentJson ([#72](https://github.com/gmrtd/gmrtd/issues/72)) ([938f412](https://github.com/gmrtd/gmrtd/commit/938f41224636e56c0714fa3e1477f975484d91e3))

## [0.8.1](https://github.com/gmrtd/gmrtd/compare/v0.8.0...v0.8.1) (2025-09-24)


### Bug Fixes

* update to make JSON field name consistent ([#70](https://github.com/gmrtd/gmrtd/issues/70)) ([a459bc4](https://github.com/gmrtd/gmrtd/commit/a459bc4d1f3d0e3595db203deca2a767a2bc74d1))

## [0.8.0](https://github.com/gmrtd/gmrtd/compare/v0.7.0...v0.8.0) (2025-09-07)


### Features

* [fixes [#67](https://github.com/gmrtd/gmrtd/issues/67)] update DE Master List to Aug 2025 version ([#68](https://github.com/gmrtd/gmrtd/issues/68)) ([7c12bb3](https://github.com/gmrtd/gmrtd/commit/7c12bb30b6fb5460afabcc5613918f1d7191136d))

## [0.7.0](https://github.com/gmrtd/gmrtd/compare/v0.6.1...v0.7.0) (2025-09-04)


### Features

* (ECDSA) Active auth signature validation ([#62](https://github.com/gmrtd/gmrtd/issues/62)) ([468430c](https://github.com/gmrtd/gmrtd/commit/468430c7bd763d6e5903ccd73814b65fb20e064b))

## [0.6.1](https://github.com/gmrtd/gmrtd/compare/v0.6.0...v0.6.1) (2025-08-25)


### Bug Fixes

* only consider EC keys (getIcPubKeyECForCAM) ([#48](https://github.com/gmrtd/gmrtd/issues/48)) ([8906cca](https://github.com/gmrtd/gmrtd/commit/8906cca08c515874730cc8e8ba62594ab48bddf7))

## [0.6.0](https://github.com/gmrtd/gmrtd/compare/v0.5.0...v0.6.0) (2025-08-22)


### Features

* add pcsc-reader app ([#41](https://github.com/gmrtd/gmrtd/issues/41)) ([fe3f726](https://github.com/gmrtd/gmrtd/commit/fe3f7265fede495c525bd67d02ffb69498be7764))

## [0.5.0](https://github.com/gmrtd/gmrtd/compare/v0.4.0...v0.5.0) (2025-08-19)


### Features

* add support for ISO-39794 ([#38](https://github.com/gmrtd/gmrtd/issues/38)) ([ad82044](https://github.com/gmrtd/gmrtd/commit/ad8204401fd827bd91c99eb6fb283620b18c1c1a))

## [0.4.0](https://github.com/gmrtd/gmrtd/compare/v0.3.1...v0.4.0) (2025-08-16)


### Features

* add mobile package ([#35](https://github.com/gmrtd/gmrtd/issues/35)) ([4351f71](https://github.com/gmrtd/gmrtd/commit/4351f71c4cd544b5d44d066c948a2569da6a035d))

## [0.3.1](https://github.com/gmrtd/gmrtd/compare/v0.3.0...v0.3.1) (2025-08-13)


### Bug Fixes

* don't panic in processResponse when bad data length ([#31](https://github.com/gmrtd/gmrtd/issues/31)) ([7c43eeb](https://github.com/gmrtd/gmrtd/commit/7c43eeb381ea253a50e87acf5cac6f7681a10dac))

## [0.3.0](https://github.com/gmrtd/gmrtd/compare/v0.2.0...v0.3.0) (2025-08-10)


### Features

* moved DG hash checks to PassiveAuth (from Reader) ([#27](https://github.com/gmrtd/gmrtd/issues/27)) ([9d81a43](https://github.com/gmrtd/gmrtd/commit/9d81a43ec6d5d072d47c617dab79f059c2da887e))

## [0.2.0](https://github.com/gmrtd/gmrtd/compare/v0.1.1...v0.2.0) (2025-08-04)


### Features

* CSCA master-list enhancements ([#25](https://github.com/gmrtd/gmrtd/issues/25)) ([3a5c3ad](https://github.com/gmrtd/gmrtd/commit/3a5c3adb11646d40d5161f95863de0b56964cceb))


### Bug Fixes

* release-please config ([#22](https://github.com/gmrtd/gmrtd/issues/22)) ([e1d841e](https://github.com/gmrtd/gmrtd/commit/e1d841e3545aaf686c85f63827de50be86b3c69a))

## [0.1.1](https://github.com/gmrtd/gmrtd/compare/v0.1.0...v0.1.1) (2025-08-02)


### Bug Fixes

* release-please config ([#22](https://github.com/gmrtd/gmrtd/issues/22)) ([e1d841e](https://github.com/gmrtd/gmrtd/commit/e1d841e3545aaf686c85f63827de50be86b3c69a))
