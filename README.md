[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=coverage)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=ncloc)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Code Smells](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=code_smells)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Technical Debt](https://sonarcloud.io/api/project_badges/measure?project=gmrtd_gmrtd&metric=sqale_index)](https://sonarcloud.io/summary/new_code?id=gmrtd_gmrtd)
[![Go Reference](https://pkg.go.dev/badge/github.com/gmrtd/gmrtd.svg)](https://pkg.go.dev/github.com/gmrtd/gmrtd)
[![codecov](https://codecov.io/gh/gmrtd/gmrtd/graph/badge.svg?token=DRKVXTREWV)](https://codecov.io/gh/gmrtd/gmrtd)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/gmrtd/gmrtd/badge)](https://scorecard.dev/viewer/?uri=github.com/gmrtd/gmrtd)
[![Mentioned in Awesome Go](https://awesome.re/mentioned-badge.svg)](https://github.com/avelino/awesome-go)

# gmrtd
Go library for reading **Machine Readable Travel Documents (MRTDs)** such as passports and identity cards, as specified by **ICAO Doc 9303**.

This library focuses on NFC protocol handling, access control, LDS parsing, and cryptographic security checks, including passive authentication and chip authentication where supported.

Higher-level concerns such as OCR and UI are intentionally left to the integrator.

## 🔎 Overview

**gmrtd** provides low-level building blocks for reading and authenticating eMRTDs:

- Access Control (BAC and PACE)
- Secure messaging and APDU handling
- LDS parsing (EF.COM, EF.SOD, Data Groups)
- Passive Authentication (SOD verification)
- Chip Authentication (where supported)
- Extended-length APDU support

The library is transport-agnostic and can be used with desktop, mobile, or embedded NFC stacks.

## 🔐 Access Control Support

### Basic Access Control (BAC)
- Legacy access control mechanism
- **MRZ-based key derivation only**
- Used by older passports and some current documents
- Automatically selected when PACE is not available

### Password Authenticated Connection Establishment (PACE)
- Supported as specified in **ICAO Doc 9303**
- Strong, modern access control mechanism
- Supported password types:
  - **MRZ** (Machine Readable Zone)
  - **CAN** (Card Access Number), commonly used by modern ID cards
- Supports multiple PACE variants:
  - ECDH (GM / CAM)
  - AES / 3DES
  - Brainpool and secp elliptic curves

The caller supplies either MRZ or CAN; **gmrtd negotiates and executes the appropriate protocol automatically** based on document capabilities.

Access control fails closed. `ReadDocument` returns an error, before any LDS file is read, when PACE fails (unless `AllowBacFallbackOnPaceError()` is set), when BAC fails, or when no secure messaging is established at all (for example a CAN read with PACE skipped or unavailable, since BAC needs the MRZ; this error wraps `reader.ErrNoSecureMessaging`). `Session.PaceErr` and `Session.BacErr` still record the cause. gomobile bindings only carry the error message, so iOS and Android apps can call `mobile.Reader.LastReadError()` to tell these cases apart (`READ_ERROR_ACCESS_CONTROL_FAILED`, usually a wrong MRZ or CAN, versus `READ_ERROR_NO_SECURE_MESSAGING`, where the MRZ is needed instead).

When EF.CardAccess is missing, gmrtd uses BAC, as ICAO 9303 specifies. EF.CardAccess isn't signed, so an attacker who can interfere with the NFC link during a read can hide it and force BAC on a document that also accepts BAC. That weakens the privacy of the read, since BAC keys come from the MRZ and a recording of the read can be decrypted offline by guessing it. With `RequireAuthenticDocument()`, it doesn't help a clone pass: Passive Authentication is unaffected, and the chip authentication a document lists in its signed data groups (DG14 or DG15) is still required (see below). Without it, a clone of a PACE-CAM document that hides EF.CardAccess gets a successful read, with trusted data and no chip authentication.

# 📦 Features
- ✅ BAC (MRZ)
- ✅ PACE-GM/IM/CAM with ECDH (MRZ and CAN)
- ✅ Secure messaging
- ✅ LDS parsing (EF.COM, EF.SOD, DGs)
- ✅ Passive Authentication (SOD verification)
- ✅ Chip Authentication (document-dependent)
- ✅ Extended-length APDU support
- ✅ Transport-agnostic design

# ⚠️ Limitations
- ❌ Terminal Authentication (TA) not implemented
- ❌ PACE with DH (GM and IM) not implemented
- ❌ No OCR or MRZ extraction
- ❌ Personal data handling and storage are the responsibility of the caller

# 🧪 Demo Application (PC/SC Reader)
A PC/SC demo reader is included in this repository as a Go command: `cmd/gmrtd-reader`.

It:
- Connects to the first available PC/SC reader
- Runs PACE by default (unless `--skipPace` is set)
- Reads and verifies the document (including passive authentication)
- Renders a HTML report (APDU logs + parsed LDS) and opens it in your browser

### Build / run
```bash
go run ./cmd/gmrtd-reader --help
```

### MRZ (BAC or PACE-MRZ)
```bash
go run ./cmd/gmrtd-reader --doc <DOCUMENT_NUMBER> --dob <YYMMDD> --exp <YYMMDD>
```

### CAN (PACE-CAN)
```bash
go run ./cmd/gmrtd-reader --can <CAN>
```

### Useful flags
```bash
# enable debug logging
--debug

# set/cap maximum Le / read size (bytes)
--maxRead 4096

# skip PACE negotiation (forces BAC where possible; mostly for debugging)
--skipPace

# fail unless the data is trusted (Passive Authentication) and, where the chip
# offers AA/CA/PACE-CAM, at least one of them verified (with --skipPace,
# PACE-CAM is not checked)
--requireAuthenticDocument
```

> Notes:
> - `--doc/--dob/--exp` and `--can` are mutually exclusive.
> - Requires a PC/SC-compatible NFC reader and a working PC/SC stack.

# ✅ Offline Document Verifier (gmrtd-verify)
Verifies a serialised CBOR document offline — no NFC hardware required. The CBOR blob is the output of `DocumentEx.ToCbor()`, typically produced by `gmrtd-reader` or the mobile SDK; the verifier replays chip authentication evidence and performs passive authentication, then opens the same HTML report as `gmrtd-reader`.

> **Chip authenticity offline:** replayed evidence only proves the chip was present if the reader that captured it is trusted. Chip Authentication and PACE-CAM evidence can be produced by anyone holding the reader's ephemeral keys, and Active Authentication evidence can be replayed from an earlier read. By default the evidence source is treated as **untrusted**, so *Authentic Chip* only reports Active Authentication bound to a `-challenge` you issued before the read. Use `-trusted-source` (`Verifier.WithTrustedSource()` / mobile `Verifier.WithTrustedSource()`) only when the file comes, unaltered, from a reader you control. The evidence can't show either, so authenticate the file itself, for example by having the reader sign it.

> **Images offline:** the data is only trusted when every data group gmrtd reads that EF.SOD lists is present, apart from the images (DG2 and DG7). A read can skip those (`SkipImages()`), and the verifier can't tell a skipped image from one left out of the export, so if you rely on the face image, check that the document has it. A live read without `SkipImages()` requires them too.

### Build / run
```bash
go run ./cmd/gmrtd-verify -help
```

### Basic usage
```bash
go run ./cmd/gmrtd-verify -file document.gmrtd
```

### Read from stdin
```bash
cat document.gmrtd | go run ./cmd/gmrtd-verify -file -
```

### With AA challenge binding
```bash
go run ./cmd/gmrtd-verify -file document.gmrtd -challenge 0102030405060708
```
Use a random challenge that you issued for this read, and accept it only once: Active Authentication evidence for a known or reused challenge can be replayed from an earlier read.

### Evidence from a trusted reader
```bash
go run ./cmd/gmrtd-verify -file document.gmrtd -trusted-source
```

### Flags
| Flag | Description |
|---|---|
| `-file <path>` | Path to a CBOR document of up to 8 MiB (use `-` for stdin) |
| `-challenge <hex>` | 8-byte AA nonce challenge (16 hex chars); binds against AA evidence to close the relay-attack window. Required for chip authenticity unless `-trusted-source` is set |
| `-trusted-source` | Treat the evidence as captured by a trusted reader and received unaltered, so Chip Authentication, PACE-CAM and unbound Active Authentication evidence count towards chip authenticity |
| `-debug` | Enable debug logging |

> Uses the same built-in CSCA trust stores as `gmrtd-reader`. See [CSCA Trust Stores](#-csca-trust-stores) for coverage.

# 🔍 CSCA Inspection Tool
A command-line utility for auditing the built-in CSCA trust stores is included at `cmd/gmrtd-csca`.

It lists every CSCA and link certificate across all bundled trust stores, grouped by country, showing key type, validity period, SKI/AKI, and which source(s) each certificate appears in. Broken link certificates (whose parent CSCA is absent from the master lists) are flagged separately.

No NFC hardware is required — useful for trust-store audits before shipping.

```bash
go run ./cmd/gmrtd-csca
```

# 📊 Sample Documents
The following documents have been successfully read using gmrtd:

| Country<br/>(Type,Year) | PACE | Chip Authentication | Ext<br/>Len | LDS<br/>Ver |
| --- | --- | --- | --- | --- |
|🇦🇺 Australia<br/>(P,2016)|n/a (BAC)|<sub>AA-rsaEncryption</sub>|Yes|0107|
|🇦🇹 Austria<br/>(P,2023)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|Yes|0107|
|🇨🇦 Canada<br/>(PP,2023)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-128<br/>secp384r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-128<br/>secp384r1</sub>|No|0108|
|🇨🇳 China<br/>(PO,2018)|n/a (BAC)|<sub>AA-rsaEncryption</sub>|No|0107|
|🇫🇮 Finland<br/>(I,2023)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP384r1</sub>|<sub>PACE-ECDH-CAM-AES-CBC-CMAC-256<br/>brainpoolP384r1</sub>|Yes|0108|
|🇫🇮 Finland<br/>(P,2024)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP384r1</sub>|<sub>PACE-ECDH-CAM-AES-CBC-CMAC-256<br/>brainpoolP384r1</sub>|Yes|0108|
|🇫🇷 France<br/>(P,2017)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>secp256r1</sub>|<sub>CA-ECDH-3DES-CBC-CBC<br/>secp256r1</sub>|Yes|0107|
|🇫🇷 France<br/>(ID,2024)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP256r1<br/>PACE-ECDH-IM-AES-CBC-CMAC-256<br/>brainpoolP256r1<br/>_(PACE-IM not supported)_</sub>|<sub>CA-ECDH-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|Yes|0108|
|🇩🇪 Germany<br/>(P,2023)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|<sub>PACE-ECDH-CAM-AES-CBC-CMAC-128<br/>brainpoolP256r1<br/>CA-ECDH-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|Yes|0108|
|🇭🇰 Hong Kong (China)<br/>(P,2025)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|<sub>AA-ecc<br/>brainpoolP256r1</sub>|Yes|0108|
|🇮🇩 Indonesia<br/>(P,2025)<br/><sub>ℹ️ 2010 CSCA Series</sub>|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|Yes|0107|
|🇲🇾 Malaysia<br/>(P,2023)|n/a (BAC)|<sub>CA-ECDH-3DES-CBC-CBC<br/>brainpoolP256r1</sub>|Yes|0107|
|🇳🇱 Netherlands<br/>(PP,2025)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP320r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-256<br/>brainpoolP512r1</sub>|Yes|0108|
|🇳🇿 New Zealand<br/>(P,2017)|<sub>PACE-ECDH-GM-3DES-CBC-CBC<br/>brainpoolP256r1</sub>|<sub>AA-rsaEncryption</sub>|No|0107|
|🇵🇭 Philippines<br/>(P,2020)|n/a (BAC)|<sub>AA-rsaEncryption</sub>|Yes|0107|
|🇵🇹 Portugal<br/>(PP,2026)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-128<br/>brainpoolP256r1</sub>|Yes|0107|
|🇷🇺 Russia<br/>(P,2020)|n/a (BAC)|<sub>CA-ECDH-3DES-CBC-CBC<br/>secp192</sub>|Yes|0107|
|🇸🇬 Singapore<br/>(PA,2023)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|⚠️ Cloneable|Yes|0108|
|🇸🇬 Singapore<br/>(PP,2025)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>brainpoolP256r1</sub>|<sub>AA-rsaEncryption</sub>|Yes|0108|
|🇹🇼 Taiwan<br/>(P,2024)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>secp256r1</sub>|⚠️ Cloneable|Yes|0107|
|🇬🇧 United Kingdom<br/>(P,2021)|<sub>PACE-ECDH-GM-AES-CBC-CMAC-256<br/>secp256r1</sub>|<sub>CA-ECDH-AES-CBC-CMAC-256<br/>secp256r1</sub>|Yes|0108|
|🇺🇸 United States<br/>(P,2021)|n/a (BAC)|⚠️ Cloneable|No|0107|

Notes:
- PACE entries may use MRZ or CAN depending on document type.
- Cloneable reflects the document’s chip feature set, not a gmrtd vulnerability.

# 🔍 Why Some Documents Are “Cloneable”
Some MRTDs do not implement **strong cryptographic anti-cloning mechanisms** (notably **Chip Authentication (CA)** or **Active Authentication (AA)**).
In these cases:
- Chip data is protected only by access control (BAC or PACE) and secure messaging
- If the access secret (MRZ/CAN) is obtained and the chip is read once, data can be copied and replayed
- This is a **document issuer design choice**, not a vulnerability in gmrtd

Cloneability does not imply that the physical document can be trivially forged.

By default `ReadDocument` only records chip authentication failures in the session. To get an error instead, call `RequireAuthenticDocument()` on the reader (`reader.Reader` or `mobile.Reader`): `ReadDocument` then fails with `reader.ErrDocumentNotAuthentic` when the data isn't trusted, or when AA, CA or PACE-CAM was attempted, or DG14 lists PACE-CAM, and none verified. DG14 is signed, unlike EF.CardAccess, which PACE is chosen from, so a clone can't hide PACE-CAM from this check if DG14 lists it; a document that lists PACE-CAM only in EF.CardAccess and EF.CardSecurity isn't covered. `SkipPace()` skips PACE-CAM with the rest of PACE, so only AA and CA count then. A document that offers none of them still passes, since its data is trusted. The rejected document is still returned with the error. gomobile bindings drop it, so iOS and Android apps get it from `mobile.Reader.RejectedDocument()` instead, for example to show the trust chain behind the rejection.

# 👁 What to Show the Person Checking a Document
Don't show only "passed" or "failed". Passive Authentication confirms that the chip's data was signed by the state that issued it and hasn't been changed. It can't tell whether the chip belongs in the booklet it was read from. A booklet printed to look like one country's passport can hold a chip with data that another country really signed.

gmrtd rejects a chip whose issuing state (DG1) differs from the country of the certificate that signed it, but it never sees the printed document. Whoever checks the document has to make that comparison, so show them the chip's own data from `DocumentEx.Summary()` (mobile: `Document.SummaryJson()`):

| Show | Field | Compare with |
|---|---|---|
| Issuing state | `IdentityAttributes.IssuingState` | The country on the cover and the data page |
| Face image | `IdentityAttributes.FaceImages` | The person, and the printed photo |
| Name, document number, dates and nationality | `IdentityAttributes` | The data page |
| Signing country | `PassiveAuth.Sod.Chain` (`Country` of each certificate) | The issuing state |
| Whether the chip was shown not to be a copy | `ChipAuthenticity` | Nothing: if no check succeeded, it could be a copy. See [Why Some Documents Are “Cloneable”](#-why-some-documents-are-cloneable) |

- **Check `DataTrusted` first.** `IdentityAttributes` is filled in even when verification fails, and then nothing vouches for it.
- **Label it as chip data.** If your app also scans the printed MRZ, keep the two apart, and don't fill gaps in one from the other.
- **Say so when the face image is missing.** A read can skip images, and `DataTrusted` can still be true without one.

# 🛡 CSCA Trust Stores
For convenience and interoperability testing, gmrtd includes built-in CSCA trust anchors sourced from:
- [Germany (DE)](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/GermanMasterList.html)
- [Netherlands (NL)](https://www.npkd.nl/masterlist.html)
- [Indonesia – 2010 CSCA series](https://www.imigrasi.go.id/csca)

Together these cover **130 countries**. These defaults can be replaced, extended, or disabled depending on your trust model.

### Compromised signing keys
gmrtd flags document signer certificates whose private keys are known to be compromised, whichever country issued them. A signature from such a key cannot show that a document is genuine. A flagged document is not necessarily forged: its holder may have a valid passport and should be offered another form of verification.

After the signatures verify, every certificate in the chains of EF.SOD and EF.CardSecurity is checked, offline, in two ways:
- **Built-in list** ([`compromised_keys.json`](compromisedkeys/compromised_keys.json)): matched by public key, or by issuer and serial number. If only the country and serial number match, that is reported as a possible match and doesn't affect the result.
- **Close primes**: an RSA key made from two primes that are close together is rejected even if it isn't listed, since anyone can calculate its private key.

By default Passive Authentication then fails with `passiveauth.ErrCertificateCompromised`. To accept such documents and only report the match, call `AllowCompromisedKeys()` on the reader, or `WithCompromisedKeysAllowed()` on the verifier (also in `mobile`), or use `passiveauth.PassiveAuthWithConfig`. Either way `Summary().PassiveAuth.CompromisedKeyCheck` (mobile: `passiveAuth.compromisedKeyCheck` in `SummaryJson()`) has the status, the date of the list, and for each match the reason, the source and how it was verified:

| Status | Meaning |
|---|---|
| `COMPROMISED` | The key is known to be compromised |
| `POSSIBLE_MATCH` | Only the country and serial number match an entry |
| `NOT_LISTED` | Nothing matched. This doesn't mean that the certificate hasn't been revoked |

This is not a revocation check: gmrtd doesn't process certificate revocation lists. A key is only listed when we have confirmed ourselves both that a CSCA in the trust store issued the certificate and that the key is weak. If you think an entry is wrong or missing, please open an issue.

### Showing the trust chain
`DocumentEx.Summary().PassiveAuth` (mobile: `Document.SummaryJson()`, under `passiveAuth`) describes the Passive Authentication result for display: the status (`VERIFIED`, `FAILED` or `NOT_PERFORMED`), the error, and for EF.SOD and EF.CardSecurity the certificate chain. Each certificate has its role (`DOCUMENT_SIGNER`, `CSCA` or `CSCA_LINK`), subject, issuer, validity, key type, signature algorithm, serial number, SKI/AKI and SHA-256 fingerprint. The same table appears in the HTML report produced by `gmrtd-reader` and `gmrtd-verify`.

When verification fails, the chain holds only the document signer certificate embedded in the document. It is chip-supplied and **unverified**: it shows who claims to have signed the data, not that the data is trusted. `expired` is reported as of now and is informational only: verification is at the time of signing, so expired certificates are normal for older documents.

# 📌 Compatibility
- Go: 1.26.10+
- Transports: PC/SC, Core NFC, Android NFC, custom APDU transceivers
- Platforms: Desktop, mobile, embedded

## Android AAR
Each release includes one Android library, `gmrtd.aar`, for all supported ABIs:

| ABI | Page size |
|---|---|
| `arm64-v8a`, `x86_64` | 16 KB compatible (also runs on 4 KB devices) |
| `armeabi-v7a` | 4 KB |

`gmrtd-android-16kb.aar` is deprecated. It is now a copy of `gmrtd.aar`, kept so that existing download links go on working. Use `gmrtd.aar` instead.

To build it yourself, install Android NDK r28 or later, point `ANDROID_NDK_HOME` at it, and run `make android`. The build checks the ABIs and the page alignment of the result, and fails if an older NDK was used.

# 📚 Specifications
- [ICAO Doc 9303 — Machine Readable Travel Documents](https://www.icao.int/publications/pages/publication.aspx?docnum=9303)
- [ISO/IEC 7816-4 — Smart card command interface](https://www.iso.org/obp/ui/#iso:std:iso-iec:7816:-4)

# 🔒 Security & Responsible Use
This library is intended for **legitimate, consent-based MRTD reading**.

Handle personal data in accordance with applicable laws and regulations.

To report a security vulnerability, see [SECURITY.md](SECURITY.md).

# 📱 Apps Using gmrtd
Projects using gmrtd to read and verify MRTDs in production:

| App | iOS | Android |
|---|---|---|
| **[Inspekt.ID](https://apps.apple.com/us/app/inspekt-id/id6794529798)** | <a href="https://apps.apple.com/us/app/inspekt-id/id6794529798"><img src="https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/c5/0b/24/c50b2463-5306-b7b1-c3fe-af1bf9ce11bb/AppIcon-1x_U007ephone-0-1-85-220-0.png/540x540bb.jpg" alt="Inspekt.ID" width="100" height="100" /></a> | — |
| **[Yivi](https://yivi.app)** | <a href="https://apps.apple.com/us/app/yivi/id1294092994"><img src="https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/96/b2/4b/96b24bf6-750e-7314-d511-fd71829b85f6/Yivi-0-0-1x_U007ephone-0-1-sRGB-85-220.png/540x540bb.jpg" alt="Yivi" width="100" height="100" /></a> | <a href="https://play.google.com/store/apps/details?id=org.irmacard.cardemu"><img src="https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/96/b2/4b/96b24bf6-750e-7314-d511-fd71829b85f6/Yivi-0-0-1x_U007ephone-0-1-sRGB-85-220.png/540x540bb.jpg" alt="Yivi" width="100" height="100" /></a> |

Using gmrtd in your app? Open a PR to add it here.

# 🤝 Contributing
Issues and pull requests are welcome.

When reporting document compatibility issues:
- **Do not upload personal data**
- Include document type/year, protocol used, and anonymised logs

# ❤️ Contributors

<a href="https://github.com/gmrtd/gmrtd/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=gmrtd/gmrtd" />
</a>

Made with [contrib.rocks](https://contrib.rocks).
