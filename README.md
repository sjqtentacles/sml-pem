# sml-pem

[![CI](https://github.com/sjqtentacles/sml-pem/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-pem/actions/workflows/ci.yml)

PEM ([RFC 7468](https://www.rfc-editor.org/rfc/rfc7468)) encode/decode in pure
Standard ML — Base64-armored DER framed by `-----BEGIN X-----` /
`-----END X-----`, with the Base64 codec supplied by the vendored
[`sml-codec`](https://github.com/sjqtentacles/sml-codec). No FFI, no external
dependencies, and **deterministic**, byte-identically under both
[MLton](http://mlton.org/) and [Poly/ML](https://www.polyml.org/).

## Status

- 619 assertions, green on MLton and Poly/ML.
- Basis-library only; deterministic across compilers.
- Vendors `sml-codec` (Layout B), so the repo builds standalone.
- Validated against a real RSA certificate fixture, exact 64-column wrapping,
  multi-block documents, CRLF/CR/LF and whitespace tolerance, and malformed-input rejection.
- Ten fixture blocks, one for each kind of object RFC 7468 gives a label to
  (sections 5 to 13), decode to the expected payloads (size and SHA-256
  computed independently) and re-encode byte for byte. The payloads are
  made-up bytes generated for this project
  ([`test/fixtures.sml`](test/fixtures.sml) gives the rule).
- Typed, line-numbered errors, lenient bundle parsing, and the three
  decoding grammars of RFC 7468 section 3 (`Lax`, `Standard`, `Strict`).
- Wave-2 prerequisite: `sml-rsa` and `sml-x509` vendor this for key/cert
  import/export.

## Install

With [`smlpkg`](https://github.com/diku-dk/smlpkg):

```
smlpkg add github.com/sjqtentacles/sml-pem
smlpkg sync
```

Include the MLB from your own (it pulls in the vendored `sml-codec`):

```
local
  $(SML_LIB)/basis/basis.mlb
  lib/github.com/sjqtentacles/sml-pem/... (via smlpkg)
in
  ...
end
```

This brings `structure Pem` (and the vendored codec structures) into scope.

## Quick start

```sml
(* der values are raw byte strings: one byte per char, 0-255 *)
val pem    = Pem.encode {label = "CERTIFICATE", der = der}
val blocks = Pem.decode pem        (* {label, der} list, in document order *)

(* multiple blocks in one document; explanatory text outside is ignored *)
val all = Pem.decode (cert ^ key)  (* [{label="CERTIFICATE",...}, {label="PRIVATE KEY",...}] *)

(* malformed blocks raise Pem.Pem *)
val () = (ignore (Pem.decode "-----BEGIN CERTIFICATE-----\nAAAA\n"))
         handle Pem.Pem msg => print ("rejected: " ^ msg ^ "\n")

(* the same problem as a value, with the line it is on *)
val () =
  case Pem.decodeResult text of
      Pem.Ok blocks => ...
    | Pem.Error {line, error} =>
        print ("line " ^ Int.toString line ^ ": " ^ Pem.errorToString error ^ "\n")

(* a CA bundle with a damaged entry: keep the rest, list what was skipped *)
val (good, bad) = Pem.decodeLenient bundle
val certs = Pem.ofKind Pem.Certificate good        (* DER strings *)

(* accept only what a conforming generator writes *)
val strict = Pem.decodeWith Pem.Strict text        (* raises Pem otherwise *)

(* read one block at a time; `rest` is a substring of `text`, not a copy *)
val SOME (first, rest) = Pem.decodeNext (Substring.full text)
```

## What's inside

| Function | Behavior |
| --- | --- |
| `encode : {label:string, der:string} -> string` | DER bytes -> PEM: Base64 wrapped at exactly 64 columns, framed by `-----BEGIN label-----` / `-----END label-----`, LF line endings, trailing newline; raises `Pem` if the label is not printable ASCII |
| `decode : string -> {label:string, der:string} list` | PEM -> every block in document order; ignores text outside boundaries; accepts CRLF, CR or LF; raises `Pem` on a malformed block |
| `type block = {label:string, der:string}` | What `decode` returns and `encode` takes |
| `decodeResult : string -> (block list, located) result` | `decode` without the exception: `Ok blocks`, or `Error {line, error}` for the first bad block |
| `decodeLenient : string -> block list * located list` | Every good block, plus one `{line, error}` per bad block; never raises |
| `decodeWith : mode -> string -> block list` | `decode` under `Strict`, `Standard` or `Lax` (see below); `decodeWith Lax = decode` |
| `decodeResultWith`, `decodeLenientWith` | `decodeResult` and `decodeLenient` under a chosen mode |
| `errorToString : error -> string` | The message `decode` raises for that error |
| `validLabel : string -> bool` | The RFC 7468 `label` grammar: printable ASCII without `-`, separated by single spaces or hyphens, or empty. `Standard` and `Strict` decoding require it; `encode` and `Lax` do not |
| `isCanonical : string -> bool` | True when the text is exactly one block as `encode` writes it |
| `decodeNext : substring -> (block * substring) option` | The first block and the text after it, as a slice of the argument, so that a loop over a document is linear; `NONE` if there is no block; raises `Pem` if the first block is malformed |
| `decodeFirst : string -> block option` | The first block only; raises `Pem` if it is malformed |
| `find : string -> block list -> block option` | First block with exactly that label |
| `filterLabel : string -> block list -> block list` | All blocks with exactly that label |
| `encodeMany : block list -> string` | The blocks one after another |
| `encodeCRLF : block -> string` | `encode` with CRLF line endings |
| `encodeBytes`, `decodeBytes` | `encode` and `decode` with the payload as a `Word8Vector.vector` |
| `kindOfLabel : string -> kind` | Label -> `Certificate`, `X509Crl`, `CertificateRequest`, `Pkcs7`, `Cms`, `PrivateKey`, `EncryptedPrivateKey`, `AttributeCertificate`, `PublicKey` (RFC 7468 section 4), `RsaPrivateKey`, `RsaPublicKey`, `EcPrivateKey`, `DsaPrivateKey`, `OpensshPrivateKey` (written by OpenSSL and OpenSSH), else `Other label`; exact match |
| `kindOfLabelLegacy : string -> kind` | `kindOfLabel`, also taking `X509 CERTIFICATE`, `X.509 CERTIFICATE`, `CRL` and `NEW CERTIFICATE REQUEST` |
| `labelOfKind : kind -> string` | The label a generator must write |
| `ofKind : kind -> block list -> string list` | Payloads of the blocks of that kind (by `kindOfLabel`) |

### Conventions

- `encode` emits LF line endings and wraps the Base64 body at **64 columns**
  (the last line may be shorter); a trailing newline follows the END line.
- The `label` is verbatim and may contain spaces (e.g. `RSA PRIVATE KEY`).
- `decode` accepts CRLF, CR and LF line endings, skips spaces and tabs after a
  boundary and inside the Base64 body, ignores explanatory text outside the
  encapsulation boundaries (per RFC 7468), and returns blocks in order.
- `decode` raises `Pem.Pem` on a malformed block: a `BEGIN` with no matching
  `END`, a `BEGIN`/`END` label mismatch, a nested `BEGIN`, or a body
  that is not Base64 in the standard alphabet with at most two `=`, at the end.
- Round-trips hold: `decode (encode x) = [x]` for any `der` and any
  printable ASCII `label` (`encode` raises `Pem.Pem` for other labels).
  `decodeWith Strict (encode x) = [x]` needs more: a non-empty `der` and a
  `label` for which `validLabel` is true.
- RFC 7468 has no encapsulated headers (the `Proc-Type:` / `DEK-Info:` lines
  of RFC 1421 that OpenSSL writes for legacy encrypted keys). They are not
  parsed: such a block is an `InvalidBody` error at its first header line.
- `encode*` (bad label), `decode`, `decodeWith`, `decodeBytes`, `decodeNext`
  and `decodeFirst` raise `Pem.Pem` and nothing else, although some return
  an `option`. `decodeResult*`, `decodeLenient*`, `isCanonical` and the rest
  never raise.
- The structure has constructors with common names (`Ok`, `Error`, `Strict`,
  `Standard`, `Lax`, `Other`, `Certificate`, ...). Write `Pem.Ok`; `open Pem`
  would shadow constructors of your own.

### Decoding modes

The three grammars of RFC 7468 section 3. All of them work line by line
(CRLF, CR or LF): a boundary is a whole line that starts with `-----BEGIN `
or `-----END ` in its first column and ends with `-----`, followed by
nothing but spaces and tabs. Lines outside the blocks are explanatory text
and are ignored, and the BEGIN and END labels must be equal. Anything a
stricter mode accepts, a laxer one accepts with the same result.

| | `Lax` (= `decode`) | `Standard` | `Strict` |
| --- | --- | --- | --- |
| RFC 7468 figure | 2 | 1 | 3 |
| Spaces or tabs after a boundary | yes | yes | no |
| Blank lines, leading spaces or tabs before the first Base64 character | yes | yes | no |
| Spaces or tabs at the end of a body line | yes | yes | no |
| Whitespace elsewhere in the body; vertical tab, form feed in the body | yes | no | no |
| Blank line between body lines | yes | no | no |
| One blank line just before END | yes | only without `=` padding | no |
| Body lines of any length | yes | yes | no: 64, last line 4 to 64 |
| `=` padding left out | yes | yes | no |
| Two `=` split over two lines | yes | yes | no |
| Non-zero unused bits before the padding (`AB==`) | yes | yes | no |
| Empty body | yes | yes | no |
| Label outside the `validLabel` grammar (`A--B`) | yes | no | no |
| END line without a line ending | yes | yes | no |
| A line outside the blocks that contains `-----BEGIN ` or `-----END ` but is not a BEGIN line | ignored | ignored | error |

#### Where the modes are not the RFC's figures

The three modes were compared with the ABNF of figures 1 to 3. These are
all the differences.

Narrower than the figure:

1. **`Lax`: boundaries are lines.** Figure 2 has no notion of a line: it
   lets any whitespace follow a boundary or precede the BEGIN boundary, and
   lets the body share a line with the boundaries. Here:
   - `-----BEGIN X-----AAAA-----END X-----` on one line is not a block. It
     reads as a BEGIN line with the label `X-----AAAA-----END X` and is
     reported as `UnterminatedBlock`.
   - A BEGIN line with a space before it, or a vertical tab or form feed
     after it, is explanatory text: `Lax` and `Standard` return no block for
     it and no error. (`Strict` reports `BadBoundary`.)
   - An END line followed by a vertical tab or form feed is not an END
     line; the block is reported as `InvalidBody` or `UnterminatedBlock`.
2. **`Lax` and `Standard`: the body must decode.** Figures 1 and 2 describe
   characters, not decodable Base64, and admit `A`, `=`, `AA=`, `AAAAA` and
   `AAAA=` as bodies. Here Base64 characters come in groups of four, the
   last group may be two or three characters, and padding, when present,
   must complete that group exactly. Anything else is an error in every
   mode.
3. **`Strict`: unused bits.** Beyond figure 3, the bits of the last
   character that encode nothing must be zero (RFC 4648 section 3.5).
4. **`Strict`: damaged boundaries outside a block.** Figure 3 says nothing
   about text around a block. `Strict` ignores it like the other modes,
   except for a line that contains `-----BEGIN ` or `-----END ` and is not a
   BEGIN line (a byte-order mark or a space before BEGIN, text after it, a
   missing hyphen, an END line that closes nothing), which is `BadBoundary`.
   A text with no trace of a boundary still gives `Ok []` in every mode, so
   check for the empty list if a block is required.

Wider than the figure:

5. **`Lax`: labels.** `Lax` does not apply the `label` production of the
   figures: `A--B`, a label with a leading or trailing space, control
   characters and bytes above 0x7E are all taken, as `decode` always did.
   Use `validLabel`, or `Standard`.
6. **`Standard`: empty body.** `-----END` directly after `-----BEGIN` is
   accepted as the empty payload, since `encode` writes that for an empty
   `der`. Figure 1 needs at least one line (which may be blank) in between.

Two things the RFC leaves to the parser are fixed: a label mismatch between
BEGIN and END is always an error (section 2 allows ignoring it), and the
encapsulated headers of RFC 1421 are not supported (see Conventions).

### Errors

`decodeResult` and `decodeLenient` give `{line, error}`; `line` is 1-based
and a CRLF counts as one line ending.

| `error` | Meaning | `line` |
| --- | --- | --- |
| `UnterminatedBlock label` | The input ends before the block's END line | the BEGIN line |
| `LabelMismatch {beginLabel, endLabel}` | The END line has another label | the END line |
| `NestedBegin label` | A second BEGIN before the block's END | the second BEGIN line |
| `InvalidBody label` | Not Base64 even for `Lax`: a character outside `A-Z a-z 0-9 + / =` and whitespace, a misplaced `=`, or an impossible length | the first line with an offending character, else the END line |
| `InvalidLabel label` | `Standard` and `Strict` only: the label fails `validLabel` | the BEGIN line |
| `Layout {label, reason}` | `Standard` and `Strict` only: the block breaks a layout rule of the mode; `reason` is one of fourteen fixed phrases, listed in [`src/pem.sig`](src/pem.sig) | the line that breaks it |
| `BadBoundary line` | `Strict` only: a line outside the blocks that contains `-----BEGIN ` or `-----END ` but is not a BEGIN line | that line |

A block that is wrong in several ways gives one error. Under `Lax` the only
check inside a block is `InvalidBody`. Under `Standard` and `Strict` it is
the fault on the earliest line (on the same line: `InvalidLabel`, whitespace
after BEGIN, `InvalidBody`, then the other layout rules), so a block with a
blank line 2 and a `!` in line 4 is `InvalidBody` at line 4 for `Lax` and
`Layout` at line 2 for `Strict`. A rule about the shape of a line blames
that line: a body line shorter than 64 characters with another one after it
is itself the line reported by `Strict`.

After a bad block `decodeLenient` resumes on the line after its END line;
after a `NestedBegin` it resumes at the second BEGIN, which opens a block of
its own, so a block that lost its END line costs only itself. After a
`BadBoundary` line `decodeLenientWith Strict` resumes on the next line; a
damaged BEGIN line therefore usually brings a second `BadBoundary` for its
END line.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml):

```
sml-pem demo
============
encode {label="CERTIFICATE", der=<48 bytes>}:
-----BEGIN CERTIFICATE-----
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v
-----END CERTIFICATE-----
decode -> label   : CERTIFICATE
decode -> der hex : 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
round-trip ok     : true

two-block document:
  block: CERTIFICATE  (3 bytes)
  block: RSA PRIVATE KEY  (4 bytes)

malformed block (BEGIN without END):
  decode result    : rejected (BEGIN CERTIFICATE without matching END)
```

[`examples/bundle.sml`](examples/bundle.sml) runs after it: a CA bundle with
a damaged entry and a truncated one, split with `decodeLenient`, then read
back one block at a time with `decodeNext`:

```
sml-pem bundle demo
===================
decode        : raised Pem "invalid Base64 body in block CERTIFICATE"
decodeResult  : line 10: invalid Base64 body in block CERTIFICATE
decodeLenient : 4 good blocks, 2 bad
  ok   CERTIFICATE (60 bytes)
  ok   X509 CERTIFICATE (10 bytes)
  ok   CERTIFICATE (50 bytes)
  ok   PRIVATE KEY (20 bytes)
  bad  line 10: invalid Base64 body in block CERTIFICATE
  bad  line 23: nested BEGIN inside block CERTIFICATE

certificates (exact label)   : 2
certificates (legacy labels) : 3
private keys                 : 1
find "PRIVATE KEY"           : 20 bytes

Lax     : 4 accepted, 2 rejected
    line 10: invalid Base64 body in block CERTIFICATE
    line 23: nested BEGIN inside block CERTIFICATE
Standard: 4 accepted, 2 rejected
    line 10: invalid Base64 body in block CERTIFICATE
    line 23: nested BEGIN inside block CERTIFICATE
Strict  : 3 accepted, 3 rejected
    line 9: Base64 line is not 64 characters in block CERTIFICATE
    line 15: last Base64 line is not padded to a multiple of 4 characters in block X509 CERTIFICATE
    line 23: nested BEGIN inside block CERTIFICATE

rewritten bundle: 4 blocks, all accepted by Strict
one at a time   : CERTIFICATE, X509 CERTIFICATE, CERTIFICATE, PRIVATE KEY
Lax    with a byte-order mark: 0 blocks, no error
Strict with a byte-order mark: line 1: not a BEGIN line
```

## Build & test

```
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run examples/demo.sml and examples/bundle.sml
make clean
```

## License

MIT — see [LICENSE](LICENSE). This covers the whole repository, test data
included: the fixture blocks are made-up bytes generated for this project.
