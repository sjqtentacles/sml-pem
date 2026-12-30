(* test_pem.sml -- PEM (RFC 7468) encode/decode suite.

   Exercises round-trips, exact 64-column wrapping, BEGIN/END framing,
   multi-block documents, CRLF/LF tolerance, a real reference CERTIFICATE
   fixture, and rejection of malformed input. *)

structure PemTests =
struct
  open Support
  structure P = Pem

  (* A real self-signed RSA-1024 certificate (DER under standard Base64,
     wrapped at 64 columns), used as a reference RFC 7468 fixture. *)
  val certPem =
    String.concatWith "\n"
      [ "-----BEGIN CERTIFICATE-----",
        "MIICCjCCAXOgAwIBAgIUSLBZKNJIPv4ekWwbb/njvTPQXyAwDQYJKoZIhvcNAQEL",
        "BQAwFzEVMBMGA1UEAwwMc21sLXBlbS10ZXN0MB4XDTI2MDYyMjAwMTEzOVoXDTI3",
        "MDYyMjAwMTEzOVowFzEVMBMGA1UEAwwMc21sLXBlbS10ZXN0MIGfMA0GCSqGSIb3",
        "DQEBAQUAA4GNADCBiQKBgQDLSbRUS0xFNKrF/v9Xx9yzBolSOkR3MISfWDCF+bMn",
        "oZRx+J3oFbTVeUmQZlO3DAaYy5xQDl2yF/yO99uuVveNQOcLu5tt+ZeqwP214f/I",
        "A+rwzI/lvfLSSI41Zs2fTZkf1VqBbikiIrVT+t5kHv9tE9Hns+0Hfv9qd593qZMp",
        "BQIDAQABo1MwUTAdBgNVHQ4EFgQUkBGTm0jtZWQErz3/UgDY268kWmAwHwYDVR0j",
        "BBgwFoAUkBGTm0jtZWQErz3/UgDY268kWmAwDwYDVR0TAQH/BAUwAwEB/zANBgkq",
        "hkiG9w0BAQsFAAOBgQAGSV/VME2amOK5tYkFfa3SvpMoFh50M2dmADmpntVlwA1J",
        "2aq9W2qkrx8XQnpUXXwQHyCEhX7IRSv3OzOMEcauQl06V/ZNmfCMIAw+49zJ6KAa",
        "tX/rNpegLqn2+06vgatgPW64GmqGHjn91GH8RqupI40PhWDeVUw912Y/n+XsuA==",
        "-----END CERTIFICATE-----",
        "" ]   (* trailing newline *)

  (* a long DER payload: 200 deterministic bytes 0..199 mod 256 *)
  val longDer = String.implode (List.tabulate (200, fn i => chr (i mod 256)))

  (* the body (Base64) lines between BEGIN and END of an encoded block *)
  fun bodyLines pem =
    let
      val ls = lines pem
      fun afterBegin [] = []
        | afterBegin (l :: rest) =
            if String.isPrefix "-----BEGIN " l then rest else afterBegin rest
      fun untilEnd [] = []
        | untilEnd (l :: rest) =
            if String.isPrefix "-----END " l then [] else l :: untilEnd rest
    in
      untilEnd (afterBegin ls)
    end

  fun crlf s = String.translate (fn #"\n" => "\r\n" | c => str c) s

  fun decodeOne pem =
    case P.decode pem of
        [b] => b
      | bs => raise Fail ("expected exactly one block, got " ^
                          Int.toString (length bs))

  fun run () =
    let
      val _ = Harness.section "PEM round-trip (encode then decode)"
      val samples =
        [ ("CERTIFICATE", ""),
          ("CERTIFICATE", hex "00"),
          ("CERTIFICATE", "hello, world"),
          ("RSA PRIVATE KEY", longDer),
          ("PUBLIC KEY", hex "deadbeefcafe") ]
      val () =
        List.app
          (fn (label, der) =>
             let val b = decodeOne (P.encode {label=label, der=der})
             in
               Harness.checkString ("round-trip label " ^ label)
                 (label, #label b);
               Harness.checkString ("round-trip der " ^ label)
                 (toHex der, toHex (#der b))
             end)
          samples

      val _ = Harness.section "PEM 64-column line wrapping"
      val pemLong = P.encode {label="CERTIFICATE", der=longDer}
      val body = bodyLines pemLong
      val () = Harness.check "has at least two body lines" (length body >= 2)
      val () =
        Harness.check "all but last body line are exactly 64 cols"
          (List.all (fn l => String.size l = 64)
             (List.take (body, length body - 1)))
      val () =
        Harness.check "last body line is 1..64 cols"
          (let val last = List.nth (body, length body - 1)
           in String.size last >= 1 andalso String.size last <= 64 end)
      val () =
        Harness.check "no body line exceeds 64 cols"
          (List.all (fn l => String.size l <= 64) body)

      val _ = Harness.section "PEM BEGIN/END framing"
      val pemFr = P.encode {label="CERTIFICATE", der=hex "0102030405"}
      val ls = lines pemFr
      val () = Harness.checkString "first line is BEGIN frame"
                 ("-----BEGIN CERTIFICATE-----", hd ls)
      val () = Harness.check "contains END frame"
                 (List.exists (fn l => l = "-----END CERTIFICATE-----") ls)
      val () = Harness.check "ends with trailing newline"
                 (String.isSuffix "-----END CERTIFICATE-----\n" pemFr)

      val _ = Harness.section "PEM multiple blocks in one input"
      val a = P.encode {label="CERTIFICATE", der=hex "aabb"}
      val b = P.encode {label="PRIVATE KEY", der=hex "ccddeeff"}
      val multi = P.decode (a ^ b)
      val () = Harness.check "two blocks decoded" (length multi = 2)
      val () = Harness.checkString "block 1 label"
                 ("CERTIFICATE", #label (List.nth (multi, 0)))
      val () = Harness.checkString "block 1 der"
                 (toHex (hex "aabb"), toHex (#der (List.nth (multi, 0))))
      val () = Harness.checkString "block 2 label"
                 ("PRIVATE KEY", #label (List.nth (multi, 1)))
      val () = Harness.checkString "block 2 der"
                 (toHex (hex "ccddeeff"), toHex (#der (List.nth (multi, 1))))

      val _ = Harness.section "PEM CRLF and LF tolerance"
      val lfPem = P.encode {label="CERTIFICATE", der=longDer}
      val lfDec = #der (decodeOne lfPem)
      val crlfDec = #der (decodeOne (crlf lfPem))
      val () = Harness.checkString "CRLF decodes same as LF"
                 (toHex lfDec, toHex crlfDec)
      val () = Harness.checkString "CRLF der matches original"
                 (toHex longDer, toHex crlfDec)

      val _ = Harness.section "PEM reference fixture (real certificate)"
      val cert = decodeOne certPem
      val () = Harness.checkString "fixture label" ("CERTIFICATE", #label cert)
      val () = Harness.check "fixture der non-empty" (String.size (#der cert) > 0)
      val () = Harness.checkString "re-encode reproduces fixture"
                 (certPem, P.encode {label="CERTIFICATE", der=(#der cert)})
      (* DER must start with SEQUENCE (0x30) for a real certificate *)
      val () = Harness.check "fixture der begins with SEQUENCE tag 0x30"
                 (String.sub (#der cert, 0) = chr 0x30)

      val _ = Harness.section "PEM ignores explanatory text outside boundaries"
      val noisy = "Subject: test\nleading junk\n" ^ certPem ^ "trailing junk\n"
      val noisyDec = P.decode noisy
      val () = Harness.check "one block despite surrounding text"
                 (length noisyDec = 1)
      val () = Harness.checkString "noisy der matches clean der"
                 (toHex (#der cert), toHex (#der (hd noisyDec)))

      val _ = Harness.section "PEM empty / no blocks"
      val () = Harness.check "no blocks -> []" (null (P.decode ""))
      val () = Harness.check "plain text -> []"
                 (null (P.decode "no pem here\njust text\n"))

      val _ = Harness.section "PEM rejects malformed input"
      val () = Harness.checkRaises "BEGIN without END raises"
                 (fn () => P.decode "-----BEGIN CERTIFICATE-----\nAAAA\n")
      val () = Harness.checkRaises "label mismatch raises"
                 (fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n")
      val () = Harness.checkRaises "nested BEGIN raises"
                 (fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n")
      val () = Harness.checkRaises "invalid base64 body raises"
                 (fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")

      (* every block of `input` as "label=hex", or "Pem" if it is rejected *)
      fun blocks input =
        String.concatWith ";"
          (List.map (fn {label, der} => label ^ "=" ^ toHex der) (P.decode input))
        handle P.Pem _ => "Pem"
      fun checkBlocks name (expected, input) =
        Harness.checkString name (expected, blocks input)
      fun block body = "-----BEGIN X-----\n" ^ body ^ "\n-----END X-----\n"

      val _ = Harness.section "PEM whitespace tolerance (RFC 7468 section 2)"
      val () = checkBlocks "space after BEGIN"
                 ("X=000000", "-----BEGIN X----- \nAAAA\n-----END X-----\n")
      val () = checkBlocks "space and tab after END"
                 ("X=000000", "-----BEGIN X-----\nAAAA\n-----END X----- \t\n")
      val () = checkBlocks "space before CRLF"
                 ("X=000000", "-----BEGIN X----- \r\nAAAA \r\n-----END X----- \r\n")
      val () = checkBlocks "space after body line" ("X=000000", block "AAAA ")
      val () = checkBlocks "whitespace inside body"
                 ("X=000000000000", block " AA AA\t\n\n\v\fAAAA")
      val () = checkBlocks "space inside a boundary is still not a boundary"
                 ("", "- ----BEGIN X-----\nAAAA\n")

      val _ = Harness.section "PEM line endings"
      val () = checkBlocks "lone CR" ("X=000000", "-----BEGIN X-----\rAAAA\r-----END X-----\r")
      val () = checkBlocks "CR, LF and CRLF mixed"
                 ("X=000000", "-----BEGIN X-----\rAAAA\n-----END X-----\r\n")
      val () = checkBlocks "CR document with text and two blocks"
                 ("A=aabb;B=ccdd",
                  String.translate (fn #"\n" => "\r" | c => str c)
                    ("text\n" ^ P.encode {label="A", der=hex "aabb"}
                     ^ P.encode {label="B", der=hex "ccdd"}))

      val _ = Harness.section "PEM body must be standard Base64"
      val () = checkBlocks "one pad" ("X=0000", block "AAA=")
      val () = checkBlocks "two pads" ("X=00", block "AA==")
      val () = checkBlocks "pads split over lines" ("X=00", block "AA=\n=")
      val () = checkBlocks "standard 62 and 63" ("X=fbffbf", block "+/+/")
      val () = checkBlocks "URL alphabet rejected" ("Pem", block "-_-_")
      val () = checkBlocks "three pads rejected" ("Pem", block "AA===")
      val () = checkBlocks "only pads beyond two rejected" ("Pem", block "===")
      val () = checkBlocks "pad in the middle rejected" ("Pem", block "AA==AAAA")
      val () = checkBlocks "leading pad rejected" ("Pem", block "=AAAA")
      val () = checkBlocks "OpenPGP checksum line rejected"
                 ("Pem", "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n=AAAA\n-----END PGP SIGNATURE-----\n")
      val () = checkBlocks "non-ASCII letter rejected" ("Pem", block "AAA\233")

      val _ = Harness.section "PEM labels"
      fun encodes label =
        (ignore (P.encode {label=label, der=""}); true) handle P.Pem _ => false
      val () = Harness.check "line break in label rejected" (not (encodes "A\nB"))
      val () = Harness.check "CR in label rejected" (not (encodes "A\rB"))
      val () = Harness.check "tab in label rejected" (not (encodes "A\tB"))
      val () = Harness.check "DEL in label rejected" (not (encodes "A\127"))
      val () = Harness.check "non-ASCII label rejected" (not (encodes "\233"))
      val () =
        List.app
          (fn l => checkBlocks ("label round-trips: \"" ^ l ^ "\"")
                     (l ^ "=00", P.encode {label=l, der=hex "00"}))
          ["", "~ !", "X509 CRL", "A-----"]
    in
      ()
    end
end
