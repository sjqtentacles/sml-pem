# sml-pem

[![CI](https://github.com/sjqtentacles/sml-pem/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-pem/actions/workflows/ci.yml)

PEM ([RFC 7468](https://www.rfc-editor.org/rfc/rfc7468)) encode/decode in pure
Standard ML — Base64-armored DER framed by `-----BEGIN X-----` /
`-----END X-----`, with the Base64 codec supplied by the vendored
[`sml-codec`](https://github.com/sjqtentacles/sml-codec). No FFI, no external
dependencies, and **deterministic**, byte-identically under both
[MLton](http://mlton.org/) and [Poly/ML](https://www.polyml.org/).

## Status

- 65 assertions, green on MLton and Poly/ML.
- Basis-library only; deterministic across compilers.
- Vendors `sml-codec` (Layout B), so the repo builds standalone.
- Validated against a real RSA certificate fixture, exact 64-column wrapping,
  multi-block documents, CRLF/CR/LF and whitespace tolerance, and malformed-input rejection.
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
```

## What's inside

| Function | Behavior |
| --- | --- |
| `encode : {label:string, der:string} -> string` | DER bytes -> PEM: Base64 wrapped at exactly 64 columns, framed by `-----BEGIN label-----` / `-----END label-----`, LF line endings, trailing newline; raises `Pem` if the label is not printable ASCII |
| `decode : string -> {label:string, der:string} list` | PEM -> every block in document order; ignores text outside boundaries; accepts CRLF, CR or LF; raises `Pem` on a malformed block |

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

## Build & test

```
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run examples/demo.sml
make clean
```

## License

MIT — see [LICENSE](LICENSE).
