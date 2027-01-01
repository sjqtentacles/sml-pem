(* test_pem_api.sml -- typed errors, decoding modes, helpers and label kinds,
   the fixture blocks of test/fixtures.sml, and checks that `Pem.decode` and
   `Pem.encode` still behave as before (against test/reference.sml and a
   naive wrapper). *)

structure PemApiTests =
struct
  open Support
  structure P = Pem
  structure F = Fixtures

  (* ---- rendering -------------------------------------------------------- *)

  fun showBlocks (bs : P.block list) =
    String.concatWith ";" (List.map (fn {label, der} => label ^ "=" ^ toHex der) bs)

  fun showError e =
    case e of
        P.UnterminatedBlock l => "UnterminatedBlock(" ^ l ^ ")"
      | P.LabelMismatch {beginLabel, endLabel} =>
          "LabelMismatch(" ^ beginLabel ^ "," ^ endLabel ^ ")"
      | P.NestedBegin l => "NestedBegin(" ^ l ^ ")"
      | P.InvalidBody l => "InvalidBody(" ^ l ^ ")"
      | P.InvalidLabel l => "InvalidLabel(" ^ l ^ ")"
      | P.Layout {label, reason} => "Layout(" ^ label ^ ": " ^ reason ^ ")"
      | P.BadBoundary l => "BadBoundary(" ^ String.toString l ^ ")"

  fun showLocated ({line, error} : P.located) =
    "L" ^ Int.toString line ^ ":" ^ showError error

  fun showResult r =
    case r of
        P.Ok bs => "ok:" ^ showBlocks bs
      | P.Error bad => showLocated bad

  fun showLenient (bs, errs) =
    showBlocks bs ^ " | " ^ String.concatWith " " (List.map showLocated errs)

  (* blocks, or the text of the Pem exception *)
  fun outcome (decode : string -> {label:string, der:string} list) input =
    ("ok:" ^ showBlocks (decode input)) handle P.Pem m => "Pem:" ^ m
  fun refOutcome input =
    ("ok:" ^ showBlocks (RefPem.decode input)) handle RefPem.Pem m => "Pem:" ^ m

  fun block body = "-----BEGIN X-----\n" ^ body ^ "\n-----END X-----\n"
  fun rep (n, s) = String.concat (List.tabulate (n, fn _ => s))
  fun swapEol eol s = String.translate (fn #"\n" => eol | c => str c) s

  (* ---- a small seeded generator (32-bit LCG, top bits) ------------------ *)

  val seed = ref (0wx2545F491 : Word32.word)
  fun rand n =
    ( seed := !seed * 0w1103515245 + 0w12345
    ; Word32.toInt (Word32.>> (!seed, 0w16)) mod n )
  fun pick xs = List.nth (xs, rand (length xs))
  fun randomBytes n = String.implode (List.tabulate (n, fn _ => chr (rand 256)))

  (* documents made of boundary lines, Base64 scraps and junk, with every
     kind of line ending *)
  val fragments =
    [ "-----BEGIN X-----", "-----END X-----", "-----BEGIN Y-----",
      "-----END Y-----", "-----BEGIN X-----", "-----END X-----",
      "AAAA", "AAAA", "QUJD", "AAA=", "AA==", "AA=", "=", "A", "-_-_", "!!!!",
      "", " ", "AA AA", "\vAAAA\f", "text", "-----BEGIN -----",
      "-----END -----", "----BEGIN X-----", "-----BEGIN X----- x",
      " -----BEGIN X-----", "-----BEGIN X-----\t", "-----END X----- " ]
  val endings = [ "\n", "\n", "\n", "\r\n", "\r", " \n", "\t\r\n", "" ]
  fun scrambled () =
    String.concat
      (List.tabulate (1 + rand 9, fn _ => pick fragments ^ pick endings))

  (* one to three blocks that are mostly well formed, so that the body and
     layout rules are reached and not only the boundary errors *)
  val bodies =
    [ "AAAA", "QUJD", "AAE=", "AQ==", "AAA=", "AA==", "AB==", "AAA", "AA=", "=",
      "", " ", " AAAA", "AAAA ", "AA AA", "AAAA\f", "!", "-_-_",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ]
  fun structured () =
    let
      fun blockText () =
        let
          val eol = pick ["\n", "\n", "\n", "\n", "\r\n", "\r"]
          fun line s = s ^ eol
        in
          String.concat
            ( [ pick ["", "", line "note"],
                line (pick ["-----BEGIN X-----", "-----BEGIN X-----",
                            "-----BEGIN X-----", "-----BEGIN X----- ",
                            "-----BEGIN A--B-----"]) ]
              @ List.tabulate (rand 4, fn _ => line (pick bodies))
              @ [ pick ["-----END X-----", "-----END X-----", "-----END X-----",
                        "-----END X-----\t", "-----END A--B-----",
                        "-----END Y-----", "junk"],
                  pick [eol, eol, eol, ""] ] )
        end
    in
      String.concat (List.tabulate (1 + rand 3, fn _ => blockText ()))
    end

  fun randomDoc () = if rand 2 = 0 then scrambled () else structured ()

  (* how many of n generated documents fail the property *)
  fun failures n (prop : string -> bool) =
    let
      fun go (0, bad) = bad
        | go (k, bad) = go (k - 1, if prop (randomDoc ()) then bad else bad + 1)
    in
      go (n, 0)
    end

  (* encode, written the slow way: one character at a time *)
  fun naiveEncode {label, der} =
    let
      fun wrap ([], _, acc) = String.implode (List.rev acc)
        | wrap (c :: cs, col, acc) =
            if col = 64 then wrap (c :: cs, 0, #"\n" :: acc)
            else wrap (cs, col + 1, c :: acc)
      val b64 = Base64.encode der
      val body = if b64 = "" then "" else wrap (String.explode b64, 0, []) ^ "\n"
    in
      "-----BEGIN " ^ label ^ "-----\n" ^ body ^ "-----END " ^ label ^ "-----\n"
    end

  fun raisesPem name (expected, thunk) =
    Harness.checkString name
      (expected,
       (ignore (thunk ()); "no exception")
       handle P.Pem m => m | _ => "another exception")

  (* ---------------------------------------------------------------------- *)

  fun fixtures () =
    let
      val _ = Harness.section "fixtures: one block per RFC 7468 label (sections 5 to 13)"
      fun one (f as {id, section, label, size, sha256, ...} : F.fixture) =
        let
          val name = "fixture " ^ Int.toString id ^ " (" ^ label ^
                     ", section " ^ section ^ ")"
          val text = F.text f
        in
          case P.decode text of
              [b] =>
                ( Harness.checkString (name ^ " label") (label, #label b)
                ; Harness.checkInt (name ^ " payload size")
                    (size, String.size (#der b))
                ; Harness.checkString (name ^ " payload SHA-256")
                    (sha256, Sha256.hexDigest (#der b))
                ; Harness.check (name ^ " payload is what the rule gives")
                    (#der b = F.payload (id, size))
                ; Harness.check (name ^ " re-encodes byte for byte")
                    (P.encode b = text)
                ; Harness.check (name ^ " is strict and canonical")
                    (P.decodeResultWith P.Strict text = P.Ok [b]
                     andalso P.decodeResultWith P.Standard text = P.Ok [b]
                     andalso P.isCanonical text)
                ; Harness.check (name ^ " with CRLF and with CR")
                    (P.decodeWith P.Strict (swapEol "\r\n" text) = [b]
                     andalso P.decodeWith P.Strict (swapEol "\r" text) = [b]
                     andalso P.encodeCRLF b = swapEol "\r\n" text) )
            | _ => Harness.check (name ^ " decodes to one block") false
        end
      val () = List.app one F.all

      (* the shapes the sizes were picked for *)
      fun bodyLines n = List.map String.size (tl (List.take (#lines (List.nth (F.all, n)), length (#lines (List.nth (F.all, n))) - 1)))
      val () = Harness.checkIntList "fixture 2: nine full lines"
                 ([64, 64, 64, 64, 64, 64, 64, 64, 64], bodyLines 1)
      val () = Harness.checkIntList "fixture 10: a single line" ([60], bodyLines 9)
      fun lastBody n =
        let val ls = #lines (List.nth (F.all, n)) in List.nth (ls, length ls - 2) end
      val () = Harness.check "fixtures end in two pads, one pad and none"
                 (String.isSuffix "==" (lastBody 0)
                  andalso String.isSuffix "=" (lastBody 2)
                  andalso not (String.isSuffix "==" (lastBody 2))
                  andalso not (String.isSuffix "=" (lastBody 5)))

      val bundle = String.concat (List.map F.text F.all)
      val blocks = P.decode bundle
      val () = Harness.checkInt "all ten in one document" (10, length blocks)
      val () = Harness.check "encodeMany rebuilds the document"
                 (P.encodeMany blocks = bundle)
      val () = Harness.checkStringList "labels in order"
                 (List.map #label F.all, List.map #label blocks)
      val () = Harness.checkInt "ofKind Certificate finds two"
                 (2, length (P.ofKind P.Certificate blocks))
      val () = Harness.checkStringList "ofKind X509Crl gives the payload"
                 ([#sha256 (List.nth (F.all, 2))],
                  List.map Sha256.hexDigest (P.ofKind P.X509Crl blocks))

      (* explanatory text before the block, as RFC 7468 section 5.2 allows *)
      val second = List.nth (F.all, 1)
      val noted =
        "Subject: CN=sml-pem test fixture 2\nIssuer: CN=sml-pem test suite\n" ^
        "Note: made-up bytes, not a certificate\n" ^
        F.text second
      val () = Harness.checkString "fixture 2 with explanatory text before it"
                 (#sha256 second,
                  case P.decodeWith P.Strict noted of
                      [b] => Sha256.hexDigest (#der b)
                    | _ => "not one block")
      val () = Harness.check "text before the block is not canonical"
                 (not (P.isCanonical noted))
    in
      ()
    end

  fun unchanged () =
    let
      val _ = Harness.section "decode and encode are unchanged"
      val () = Harness.checkInt "decode = reference decoder on 3000 documents"
                 (0, failures 3000
                       (fn d => outcome P.decode d = refOutcome d))
      val () = Harness.checkInt "decodeWith Lax = decode on 1000 documents"
                 (0, failures 1000
                       (fn d => outcome (P.decodeWith P.Lax) d = outcome P.decode d))
      val () =
        Harness.checkInt "decodeResult agrees with decode on 1000 documents"
          (0, failures 1000
                (fn d =>
                   outcome P.decode d =
                   (case P.decodeResult d of
                        P.Ok bs => "ok:" ^ showBlocks bs
                      | P.Error {error, ...} => "Pem:" ^ P.errorToString error)))
      val () =
        Harness.checkInt "decodeLenient agrees with decodeResult on 1000 documents"
          (0, failures 1000
                (fn d =>
                   case (P.decodeLenient d, P.decodeResult d) of
                       ((bs, []), P.Ok bs') => bs = bs'
                     | ((_, e :: _), P.Error e') => e = e'
                     | _ => false))
      val () =
        Harness.checkInt "repeated decodeNext = decode on 1000 documents"
          (0, failures 1000
                (fn d =>
                   let
                     fun all (s, acc) =
                       case P.decodeNext s of
                           NONE => List.rev acc
                         | SOME (b, rest) => all (rest, b :: acc)
                   in
                     outcome (fn s => all (Substring.full s, [])) d = outcome P.decode d
                   end))
      val () =
        Harness.checkInt "Strict within Standard within Lax on 2000 documents"
          (0, failures 2000
                (fn d =>
                   let
                     val strict = P.decodeResultWith P.Strict d
                     val standard = P.decodeResultWith P.Standard d
                     val lax = P.decodeResultWith P.Lax d
                     fun within (P.Ok a, P.Ok b) = a = b
                       | within (P.Ok _, P.Error _) = false
                       | within (P.Error _, _) = true
                   in
                     within (strict, standard) andalso within (standard, lax)
                   end))

      (* Strict accepts nothing but what encode writes: damage an encoded
         block by one character; if Strict still returns one block, the
         text (line endings aside) must still contain its encoding. *)
      fun normalise s =
        let
          fun go ([], acc) = String.implode (List.rev acc)
            | go (#"\r" :: #"\n" :: cs, acc) = go (cs, #"\n" :: acc)
            | go (#"\r" :: cs, acc) = go (cs, #"\n" :: acc)
            | go (c :: cs, acc) = go (cs, c :: acc)
        in
          go (String.explode s, [])
        end
      fun damaged () =
        let
          val text = P.encode {label = pick ["X", "A B"], der = randomBytes (1 + rand 100)}
          val i = rand (String.size text + 1)
          val j = if i = String.size text then i else i + rand 2
          val ins = pick ["", " ", "\n", "\r", "\t", "=", "A", "-", "\f"]
        in
          String.substring (text, 0, i) ^ ins ^ String.extract (text, j, NONE)
        end
      fun strictIsExact () =
        let
          fun go (0, bad, kept) = (bad, kept)
            | go (k, bad, kept) =
                let val d = damaged ()
                in
                  case P.decodeResultWith P.Strict d of
                      P.Ok [b] =>
                        go (k - 1,
                            if String.isSubstring (P.encode b) (normalise d)
                            then bad else bad + 1,
                            kept + 1)
                    | _ => go (k - 1, bad, kept)
                end
        in
          go (3000, 0, 0)
        end
      val (bad, kept) = strictIsExact ()
      val () = Harness.checkInt "Strict: a damaged block is rejected or still exact (3000 tries)"
                 (0, bad)
      val () = Harness.check "some damaged blocks were still exact, most were rejected"
                 (kept > 50 andalso kept < 1500)

      (* the messages themselves, which the reference fixes *)
      val () = raisesPem "message: unterminated"
                 ("BEGIN CERTIFICATE without matching END",
                  fn () => P.decode "-----BEGIN CERTIFICATE-----\nAAAA\n")
      val () = raisesPem "message: label mismatch"
                 ("END label mismatch: BEGIN CERTIFICATE vs END PRIVATE KEY",
                  fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n")
      val () = raisesPem "message: nested BEGIN"
                 ("nested BEGIN inside block CERTIFICATE",
                  fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n")
      val () = raisesPem "message: invalid body"
                 ("invalid Base64 body in block CERTIFICATE",
                  fn () => P.decode
                    "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
      val () = raisesPem "message: encode with a line break in the label"
                 ("label contains a non-printable or non-ASCII character",
                  fn () => P.encode {label = "A\nB", der = ""})
      val () = raisesPem "encodeCRLF checks the label too"
                 ("label contains a non-printable or non-ASCII character",
                  fn () => P.encodeCRLF {label = "A\rB", der = ""})

      val _ = Harness.section "encode layout"
      val longDer = String.implode (List.tabulate (200, fn i => chr i))
      val ls = lines (P.encode {label = "CERTIFICATE", der = longDer})
      val () = Harness.checkIntList "200 bytes: 7 lines, body 64,64,64,64,12"
                 ([27, 64, 64, 64, 64, 12, 25, 0], List.map String.size ls)
      val () = Harness.checkString "END is the last line"
                 ("-----END CERTIFICATE-----", List.nth (ls, length ls - 2))
      fun bodyWidths n =
        let val ls = lines (P.encode {label = "X", der = randomBytes n})
        in List.map String.size (List.take (List.drop (ls, 1), length ls - 3)) end
      val () = Harness.checkIntList "0 bytes: no body line" ([], bodyWidths 0)
      val () = Harness.checkIntList "47 bytes: one line of 64" ([64], bodyWidths 47)
      val () = Harness.checkIntList "48 bytes: one line of 64" ([64], bodyWidths 48)
      val () = Harness.checkIntList "49 bytes: 64 then 4" ([64, 4], bodyWidths 49)
      val () = Harness.checkIntList "96 bytes: 64 and 64" ([64, 64], bodyWidths 96)
      val () = Harness.check "47 bytes end in one pad, 49 in two"
                 (String.isSubstring "=\n-----END" (P.encode {label = "X", der = randomBytes 47})
                  andalso String.isSubstring "==\n-----END" (P.encode {label = "X", der = randomBytes 49}))

      (* payload lengths 0..200, pseudo-random bytes *)
      fun count prop =
        let
          fun go (n, bad) =
            if n > 200 then bad
            else
              let val b = {label = pick ["CERTIFICATE", "X509 CRL", "", "a.b"],
                           der = randomBytes n}
              in go (n + 1, if prop b then bad else bad + 1) end
        in
          go (0, 0)
        end
      val () = Harness.checkInt "encode = naive wrapper, lengths 0..200"
                 (0, count (fn b => P.encode b = naiveEncode b))
      val () = Harness.checkInt "encode = reference encoder, lengths 0..200"
                 (0, count (fn b => P.encode b = RefPem.encode b))
      val () = Harness.checkInt "decode (encode x) = [x], lengths 0..200"
                 (0, count (fn b => P.decode (P.encode b) = [b]))
      val () = Harness.checkInt "encode output is canonical, lengths 0..200"
                 (0, count (fn b => P.isCanonical (P.encode b)))
      val () = Harness.checkInt "Strict takes encode output, lengths 1..200"
                 (0, count (fn b => #der b = ""
                                    orelse P.decodeWith P.Strict (P.encode b) = [b]))
      val () = Harness.checkInt "CRLF round-trip, lengths 0..200"
                 (0, count (fn b =>
                       P.encodeCRLF b = swapEol "\r\n" (P.encode b)
                       andalso P.decode (P.encodeCRLF b) = [b]))
    in
      ()
    end

  fun typedErrors () =
    let
      val _ = Harness.section "decodeResult: typed errors with line numbers"
      fun check name (expected, input) =
        Harness.checkString name (expected, showResult (P.decodeResult input))
      val () = check "no blocks" ("ok:", "just text\n")
      val () = check "one block" ("ok:X=000000", block "AAAA")
      val () = check "unterminated: the BEGIN line"
                 ("L3:UnterminatedBlock(CERTIFICATE)",
                  "a\nb\n-----BEGIN CERTIFICATE-----\nAAAA\n")
      val () = check "label mismatch: the END line"
                 ("L5:LabelMismatch(A,B)",
                  "text\n\n-----BEGIN A-----\nAAAA\n-----END B-----\n")
      val () = check "nested BEGIN: the second BEGIN line"
                 ("L3:NestedBegin(A)",
                  "-----BEGIN A-----\nAAAA\n-----BEGIN B-----\nAAAA\n-----END B-----\n")
      val () = check "bad character: its line"
                 ("L3:InvalidBody(X)", block "AAAA\n!!!!\nAAAA")
      val () = check "URL alphabet: its line"
                 ("L4:InvalidBody(X)", block "AAAA\nAAAA\nAA-_")
      val () = check "Base64 after padding: the line after the padding"
                 ("L4:InvalidBody(X)", block "AAAA\nAA==\nAAAA")
      val () = check "third pad: its line"
                 ("L3:InvalidBody(X)", block "AA==\n=")
      val () = check "impossible length: the END line"
                 ("L3:InvalidBody(X)", block "AAAAA")
      val () = check "padding that completes no group: the END line"
                 ("L4:InvalidBody(X)", block "AAAA\nAAAA=")
      val () = check "CRLF is one line ending"
                 ("L4:InvalidBody(X)",
                  "a\r\nb\r\n-----BEGIN X-----\r\n!\r\n-----END X-----\r\n")
      val () = check "CR line endings"
                 ("L4:InvalidBody(X)", "a\rb\r-----BEGIN X-----\r!\r-----END X-----\r")
      val () = check "mixed line endings"
                 ("L5:InvalidBody(X)", "a\rb\n\r\n-----BEGIN X-----\n!\r-----END X-----")
      val () = check "LF then CR is two line endings"
                 ("L4:InvalidBody(X)", "a\n\r-----BEGIN X-----\n!\n-----END X-----")
      val () = check "only the first error is reported"
                 ("L2:InvalidBody(X)", block "!" ^ block "?" ^ "-----BEGIN Z-----\n")
      val () = check "a good block before a bad one is not returned"
                 ("L5:InvalidBody(X)", block "AAAA" ^ block "!")
      val () = check "the label of the BEGIN line names the block"
                 ("L2:InvalidBody(RSA PRIVATE KEY)",
                  "-----BEGIN RSA PRIVATE KEY-----\n*\n-----END RSA PRIVATE KEY-----\n")

      val () = check "RFC 1421 headers are not parsed: the first header line"
                 ("L2:InvalidBody(RSA PRIVATE KEY)",
                  "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n" ^
                  "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" ^
                  "AAAA\n-----END RSA PRIVATE KEY-----\n")

      val _ = Harness.section "errorToString"
      fun msg name (expected, e) =
        Harness.checkString name (expected, P.errorToString e)
      val () = msg "UnterminatedBlock"
                 ("BEGIN X without matching END", P.UnterminatedBlock "X")
      val () = msg "LabelMismatch"
                 ("END label mismatch: BEGIN A vs END B",
                  P.LabelMismatch {beginLabel = "A", endLabel = "B"})
      val () = msg "NestedBegin" ("nested BEGIN inside block X", P.NestedBegin "X")
      val () = msg "InvalidBody" ("invalid Base64 body in block X", P.InvalidBody "X")
      val () = msg "InvalidLabel, unprintable"
                 ("label contains a non-printable or non-ASCII character",
                  P.InvalidLabel "A\nB")
      val () = msg "InvalidLabel, printable"
                 ("label is not an RFC 7468 label: A--B", P.InvalidLabel "A--B")
      val () = msg "Layout"
                 ("whitespace in the Base64 body in block X",
                  P.Layout {label = "X", reason = "whitespace in the Base64 body"})

      val _ = Harness.section "decodeLenient: skip bad blocks"
      fun lenient name (expected, input) =
        Harness.checkString name (expected, showLenient (P.decodeLenient input))
      val good = fn l => P.encode {label = l, der = hex "aabb"}
      val () = lenient "clean document" ("A=aabb;B=aabb | ", good "A" ^ good "B")
      val () = lenient "no blocks" (" | ", "text\n")
      val () = lenient "bad body between two good blocks"
                 ("A=aabb;C=aabb | L5:InvalidBody(X)",
                  good "A" ^ block "!!!!" ^ good "C")
      val () = lenient "label mismatch, then a good block"
                 ("C=aabb | L3:LabelMismatch(A,B)",
                  "-----BEGIN A-----\nAAAA\n-----END B-----\n" ^ good "C")
      val () = lenient "missing END: the next BEGIN opens a good block"
                 ("B=000000 | L3:NestedBegin(A)",
                  "-----BEGIN A-----\nAAAA\n-----BEGIN B-----\nAAAA\n-----END B-----\n")
      val () = lenient "truncated last block"
                 ("A=aabb | L4:UnterminatedBlock(B)",
                  good "A" ^ "-----BEGIN B-----\nqrs=\n")
      val () = lenient "three BEGIN lines and nothing else"
                 (" | L2:NestedBegin(A) L3:NestedBegin(B) L3:UnterminatedBlock(C)",
                  "-----BEGIN A-----\n-----BEGIN B-----\n-----BEGIN C-----\n")
      val () = lenient "every block bad"
                 (" | L2:InvalidBody(X) L5:InvalidBody(X)", block "!" ^ block "?")
      val () = lenient "stray END outside a block is text"
                 ("A=aabb | ", "-----END A-----\n" ^ good "A" ^ "-----END A-----\n")
      val () =
        Harness.checkString "lenient under Strict reports layout, keeps the rest"
          ("A=aabb;C=aabb | L5:Layout(X: last Base64 line is not padded to a multiple of 4 characters)",
           showLenient (P.decodeLenientWith P.Strict (good "A" ^ block "AAA" ^ good "C")))
    in
      ()
    end

  fun modes () =
    let
      val _ = Harness.section "decoding modes (RFC 7468 section 3)"
      (* expected: (Lax, Standard, Strict); "=" means same as the one before *)
      fun check name ((lax, standard, strict), input) =
        let
          val standard = if standard = "=" then lax else standard
          val strict = if strict = "=" then standard else strict
          fun one (tag, mode, expected) =
            Harness.checkString (name ^ " [" ^ tag ^ "]")
              (expected, showResult (P.decodeResultWith mode input))
        in
          one ("lax", P.Lax, lax);
          one ("standard", P.Standard, standard);
          one ("strict", P.Strict, strict)
        end
      fun lay (n, reason) = "L" ^ Int.toString n ^ ":Layout(X: " ^ reason ^ ")"
      val wsStd = "whitespace inside a Base64 line"
      val wsStrict = "whitespace in the Base64 body"
      val blankStrict = "blank line in the Base64 body"
      val afterEnd = "text or blank line after the end of the Base64 body"
      val not64 = "Base64 line is not 64 characters"
      val unpadded = "last Base64 line is not padded to a multiple of 4 characters"
      val a64 = rep (64, "A")
      val z48 = rep (96, "0")

      val () = check "as encode writes it" (("ok:X=000000", "=", "="), block "AAAA")
      val () = check "space after BEGIN"
                 (("ok:X=000000", "=", lay (1, "whitespace after the BEGIN boundary")),
                  "-----BEGIN X----- \nAAAA\n-----END X-----\n")
      val () = check "tab after END"
                 (("ok:X=000000", "=", lay (3, "whitespace after the END boundary")),
                  "-----BEGIN X-----\nAAAA\n-----END X-----\t\n")
      val () = check "no line ending after END"
                 (("ok:X=000000", "=", lay (3, "no line ending after the END boundary")),
                  "-----BEGIN X-----\nAAAA\n-----END X-----")
      val () = check "CRLF line endings"
                 (("ok:X=000000", "=", "="), swapEol "\r\n" (block "AAAA"))
      val () = check "CR line endings"
                 (("ok:X=000000", "=", "="), swapEol "\r" (block "AAAA"))
      val () = check "text before and after"
                 (("ok:X=000000", "=", "="), "note\n\n" ^ block "AAAA" ^ "more\n")
      val () = check "space at the end of a body line"
                 (("ok:X=000000", "=", lay (2, wsStrict)), block "AAAA ")
      val () = check "space before the first body character"
                 (("ok:X=000000", "=", lay (2, wsStrict)), block " AAAA")
      val () = check "blank line after BEGIN"
                 (("ok:X=000000", "=", lay (2, blankStrict)), block "\nAAAA")
      val () = check "blank and space-only lines after BEGIN"
                 (("ok:X=000000", "=", lay (2, wsStrict)), block "  \n\t\n  AAAA")
      val () = check "space before a later body line"
                 (("ok:X=000000000000", lay (3, wsStd), lay (2, not64)),
                  block "AAAA\n AAAA")
      val () = check "space before a later body line, full line before it"
                 (("ok:X=" ^ z48 ^ "000000", lay (3, wsStd), lay (3, wsStrict)),
                  block (a64 ^ "\n AAAA"))
      val () = check "space inside a body line"
                 (("ok:X=000000", lay (2, wsStd), lay (2, wsStrict)), block "AA AA")
      val () = check "vertical tab at the end of a body line"
                 (("ok:X=000000", lay (2, wsStd), lay (2, wsStrict)), block "AAAA\v")
      val () = check "form feed line after BEGIN"
                 (("ok:X=000000", lay (2, wsStd), lay (2, wsStrict)), block "\f\nAAAA")
      (* Strict: line 2 is short and another Base64 line follows, so it is
         the earliest line at fault, before the blank line *)
      val () = check "blank line between body lines"
                 (("ok:X=000000000000", lay (4, afterEnd), lay (2, not64)),
                  block "AAAA\n\nAAAA")
      val () = check "space-only line between body lines"
                 (("ok:X=000000000000", lay (4, afterEnd), lay (2, not64)),
                  block "AAAA\n  \nAAAA")
      val () = check "blank line between full body lines"
                 (("ok:X=" ^ z48 ^ "000000", lay (4, afterEnd), lay (3, blankStrict)),
                  block (a64 ^ "\n\nAAAA"))
      val () = check "one blank line before END"
                 (("ok:X=000000", "=", lay (3, blankStrict)), block "AAAA\n")
      val () = check "two blank lines before END"
                 (("ok:X=000000", lay (4, afterEnd), lay (3, blankStrict)),
                  block "AAAA\n\n")
      val () = check "blank line after the padding"
                 (("ok:X=00", lay (3, afterEnd), lay (3, blankStrict)), block "AA==\n")
      val () = check "padding split over two lines"
                 (("ok:X=00", "=", lay (2, not64)), block "AA=\n=")
      val () = check "padding split, blanks after each"
                 (("ok:X=00", "=", lay (2, wsStrict)), block "AA= \n=\t")
      val () = check "blank line between the two pads"
                 (("ok:X=00", lay (3, "blank line between the padding characters"),
                   lay (2, not64)),
                  block "AA=\n\n=")
      val () = check "padding left out (3 characters)"
                 (("ok:X=0000", "=", lay (2, unpadded)), block "AAA")
      val () = check "padding left out (2 characters)"
                 (("ok:X=00", "=", lay (2, unpadded)), block "AA")
      val () = check "one pad, unused bits zero"
                 (("ok:X=0001", "=", "="), block "AAE=")
      val () = check "one pad, unused bits set"
                 (("ok:X=0000", "=", lay (2, "non-zero unused bits before the padding")),
                  block "AAB=")
      val () = check "two pads, unused bits zero"
                 (("ok:X=01", "=", "="), block "AQ==")
      val () = check "two pads, unused bits set"
                 (("ok:X=00", "=", lay (2, "non-zero unused bits before the padding")),
                  block "AB==")
      val () = check "two short lines"
                 (("ok:X=000000000000", "=", lay (2, not64)), block "AAAA\nAAAA")
      val () = check "one line of 68"
                 (("ok:X=" ^ rep (51, "00"), "=",
                   lay (2, "Base64 line longer than 64 characters")),
                  block (a64 ^ "AAAA"))
      val () = check "one line of 64"
                 (("ok:X=" ^ z48, "=", "="), block a64)
      val () = check "64 then 4"
                 (("ok:X=" ^ rep (51, "00"), "=", "="), block (a64 ^ "\nAAAA"))
      val () = check "64 then 64 then 2 and two pads"
                 (("ok:X=" ^ z48 ^ z48 ^ "00", "=", "="),
                  block (a64 ^ "\n" ^ a64 ^ "\nAA=="))
      val () = check "4 then 64"
                 (("ok:X=" ^ rep (51, "00"), "=", lay (2, not64)),
                  block ("AAAA\n" ^ a64))
      val () = check "empty body"
                 (("ok:X=", "=", lay (2, "empty Base64 body")),
                  "-----BEGIN X-----\n-----END X-----\n")
      val () = check "only a blank line in the body"
                 (("ok:X=", "=", lay (2, blankStrict)), block "")
      val () = check "a layout fault on an earlier line than a bad character"
                 (("L3:InvalidBody(X)", lay (2, wsStd), lay (2, wsStrict)),
                  block "AA AA\n!!!!")
      val () = check "a bad character on an earlier line than a layout fault"
                 (("L2:InvalidBody(X)", "=", "="), block "!!!!\nAA AA")
      val () = check "a bad character and a layout fault on one line"
                 (("L2:InvalidBody(X)", "=", "="), block "AA A!")
      val () = check "impossible length: an error in every mode"
                 (("L3:InvalidBody(X)", "=", lay (2, unpadded)), block "AAAAA")
      val () = check "label with a doubled hyphen"
                 (("ok:A--B=000000", "L1:InvalidLabel(A--B)", "="),
                  "-----BEGIN A--B-----\nAAAA\n-----END A--B-----\n")
      val () = check "label ending in a space"
                 (("ok:A =000000", "L1:InvalidLabel(A )", "="),
                  "-----BEGIN A -----\nAAAA\n-----END A -----\n")
      val () = check "empty label"
                 (("ok:=000000", "=", "="), "-----BEGIN -----\nAAAA\n-----END -----\n")
      val () = check "lower-case label (the grammar allows it)"
                 (("ok:key.v1=000000", "=", "="),
                  "-----BEGIN key.v1-----\nAAAA\n-----END key.v1-----\n")
      val () = check "label mismatch in every mode"
                 (("L3:LabelMismatch(A,B)", "=", "="),
                  "-----BEGIN A-----\nAAAA\n-----END B-----\n")
      val () = check "unterminated in every mode"
                 (("L1:UnterminatedBlock(X)", "=", "="), "-----BEGIN X-----\nAAAA\n")
      val () = check "a boundary must start its line"
                 (("ok:", "=", "L1:BadBoundary( -----BEGIN X-----)"),
                  " -----BEGIN X-----\nAAAA\n-----END X-----\n")
      val () = check "second block strict, first not"
                 (("ok:X=0000;X=000000", "=", lay (2, unpadded)),
                  block "AAA" ^ block "AAAA")

      val () = raisesPem "decodeWith raises Pem with the reason"
                 ("whitespace in the Base64 body in block X",
                  fn () => P.decodeWith P.Strict (block "AAAA "))
      val () = raisesPem "decodeWith Strict: label"
                 ("label is not an RFC 7468 label: A--B",
                  fn () => P.decodeWith P.Strict
                             "-----BEGIN A--B-----\nAAAA\n-----END A--B-----\n")

      val _ = Harness.section "validLabel (RFC 7468 label grammar)"
      fun label (s, expected) =
        Harness.checkBool ("validLabel \"" ^ String.toString s ^ "\"")
          (expected, P.validLabel s)
      val () =
        List.app label
          [ ("", true), ("CERTIFICATE", true), ("X509 CRL", true),
            ("ENCRYPTED PRIVATE KEY", true), ("A-B", true), ("A B-C D", true),
            ("a.b!~", true), ("X", true),
            (" ", false), ("-", false), ("A ", false), (" A", false),
            ("-A", false), ("A-", false), ("A  B", false), ("A--B", false),
            ("A -B", false), ("A- B", false), ("A\tB", false), ("A\nB", false),
            ("A\127", false), ("A\233", false) ]

      val _ = Harness.section "isCanonical"
      fun canon name (expected, s) =
        Harness.checkBool name (expected, P.isCanonical s)
      val one = P.encode {label = "CERTIFICATE", der = "hello, world"}
      val () = canon "encode output" (true, one)
      val () = canon "empty payload" (true, P.encode {label = "X", der = ""})
      val () = canon "CRLF" (false, P.encodeCRLF {label = "X", der = "abc"})
      val () = canon "text after" (false, one ^ "note\n")
      val () = canon "blank line before" (false, "\n" ^ one)
      val () = canon "two blocks" (false, one ^ one)
      val () = canon "no final line ending"
                 (false, String.substring (one, 0, String.size one - 1))
      val () = canon "padding left out" (false, block "AAA")
      val () = canon "unused bits set" (false, block "AB==")
      val () = canon "short lines" (false, block "AAAA\nAAAA")
      val () = canon "no block" (false, "")
      val () = canon "malformed" (false, "-----BEGIN X-----\nAAAA\n")
    in
      ()
    end

  fun helpers () =
    let
      val _ = Harness.section "decodeNext and decodeFirst"
      val a = P.encode {label = "A", der = hex "aa"}
      val b = P.encode {label = "B", der = hex "bb"}
      fun showNext r =
        case r of
            NONE => "NONE"
          | SOME (blk, rest) =>
              showBlocks [blk] ^ " rest=" ^ String.toString (Substring.string rest)
      fun nextOf name (expected, input) =
        Harness.checkString name
          (expected, showNext (P.decodeNext input) handle P.Pem m => "Pem:" ^ m)
      fun next name (expected, input) = nextOf name (expected, Substring.full input)
      val () = next "first of two, text between"
                 ("A=aa rest=mid\\n" ^ String.toString b, "junk\n" ^ a ^ "mid\n" ^ b)
      val () = next "last block" ("B=bb rest=", b)
      val () = next "nothing left" ("NONE", "")
      val () = next "text only" ("NONE", "no pem here\n")
      val () = next "no line ending after END"
                 ("A=aa rest=", String.substring (a, 0, String.size a - 1))
      val () = next "CRLF: the rest starts after the LF"
                 ("A=aa rest=x\\r\\n", swapEol "\r\n" a ^ "x\r\n")
      val () = next "CR: the rest starts after the CR"
                 ("A=aa rest=x", swapEol "\r" a ^ "x")
      val () = next "a bad later block is not looked at"
                 ("A=aa rest=-----BEGIN B-----\\n!\\n", a ^ "-----BEGIN B-----\n!\n")
      val () = next "a bad first block raises"
                 ("Pem:invalid Base64 body in block X", block "!" ^ a)
      val () = Harness.checkString "decodeFirst"
                 ("A=aa", case P.decodeFirst (a ^ b) of
                              SOME blk => showBlocks [blk] | NONE => "NONE")
      val () = Harness.check "decodeFirst of text is NONE"
                 (not (isSome (P.decodeFirst "text")))
      val () = Harness.check "decodeFirst ignores a truncated second block"
                 (P.decodeFirst (a ^ "-----BEGIN B-----\n") = SOME {label = "A", der = hex "aa"})

      val _ = Harness.section "find, filterLabel, encodeMany, encodeCRLF, bytes"
      val blocks = [ {label = "A", der = "1"}, {label = "B", der = "2"},
                     {label = "A", der = "3"} ]
      val () = Harness.check "find takes the first match"
                 (P.find "A" blocks = SOME {label = "A", der = "1"})
      val () = Harness.check "find: no match" (P.find "a" blocks = NONE)
      val () = Harness.checkStringList "filterLabel keeps order"
                 (["1", "3"], List.map #der (P.filterLabel "A" blocks))
      val () = Harness.checkInt "filterLabel: no match"
                 (0, length (P.filterLabel "C" blocks))
      val () = Harness.checkString "encodeMany of nothing" ("", P.encodeMany [])
      val () = Harness.check "encodeMany is the blocks in a row"
                 (P.encodeMany blocks = String.concat (List.map P.encode blocks)
                  andalso P.decode (P.encodeMany blocks) = blocks)
      val () = Harness.checkString "encodeCRLF"
                 ("-----BEGIN X-----\r\nAAAA\r\n-----END X-----\r\n",
                  P.encodeCRLF {label = "X", der = hex "000000"})
      val bytes = Word8Vector.fromList [0w0, 0w1, 0w254, 0w255]
      val () = Harness.checkString "encodeBytes"
                 (P.encode {label = "X", der = hex "0001feff"},
                  P.encodeBytes {label = "X", der = bytes})
      val () = Harness.check "decodeBytes"
                 (case P.decodeBytes (P.encodeBytes {label = "X", der = bytes} ^ a) of
                      [{label = "X", der}, {label = "A", der = der2}] =>
                        der = bytes andalso der2 = Word8Vector.fromList [0wxaa]
                    | _ => false)
      val () = raisesPem "decodeBytes raises like decode"
                 ("BEGIN X without matching END",
                  fn () => P.decodeBytes "-----BEGIN X-----\n")

      val _ = Harness.section "label kinds (RFC 7468 section 4)"
      val table =
        [ (P.Certificate, "CERTIFICATE"), (P.X509Crl, "X509 CRL"),
          (P.CertificateRequest, "CERTIFICATE REQUEST"), (P.Pkcs7, "PKCS7"),
          (P.Cms, "CMS"), (P.PrivateKey, "PRIVATE KEY"),
          (P.EncryptedPrivateKey, "ENCRYPTED PRIVATE KEY"),
          (P.AttributeCertificate, "ATTRIBUTE CERTIFICATE"),
          (P.PublicKey, "PUBLIC KEY"), (P.RsaPrivateKey, "RSA PRIVATE KEY"),
          (P.RsaPublicKey, "RSA PUBLIC KEY"), (P.EcPrivateKey, "EC PRIVATE KEY"),
          (P.DsaPrivateKey, "DSA PRIVATE KEY"),
          (P.OpensshPrivateKey, "OPENSSH PRIVATE KEY") ]
      val () =
        List.app
          (fn (k, l) =>
             ( Harness.checkString ("labelOfKind: " ^ l) (l, P.labelOfKind k)
             ; Harness.check ("kindOfLabel: " ^ l)
                 (P.kindOfLabel l = k andalso P.kindOfLabelLegacy l = k
                  andalso P.validLabel l) ))
          table
      val () = Harness.check "the fixtures carry the nine labels of RFC 7468 figure 4"
                 (List.map (P.kindOfLabel o #label) F.all =
                  [ P.Certificate, P.Certificate, P.X509Crl, P.CertificateRequest,
                    P.Pkcs7, P.Cms, P.PrivateKey, P.EncryptedPrivateKey,
                    P.AttributeCertificate, P.PublicKey ])
      val () = Harness.check "unknown label is Other"
                 (P.kindOfLabel "PGP MESSAGE" = P.Other "PGP MESSAGE")
      val () = Harness.check "labels are case-sensitive"
                 (P.kindOfLabel "certificate" = P.Other "certificate")
      val () = Harness.checkString "labelOfKind (Other s) = s"
                 ("TRUSTED CERTIFICATE", P.labelOfKind (P.Other "TRUSTED CERTIFICATE"))
      val () =
        List.app
          (fn (l, k) =>
             Harness.check ("legacy label: " ^ l)
               (P.kindOfLabelLegacy l = k andalso P.kindOfLabel l = P.Other l))
          [ ("X509 CERTIFICATE", P.Certificate),
            ("X.509 CERTIFICATE", P.Certificate), ("CRL", P.X509Crl),
            ("NEW CERTIFICATE REQUEST", P.CertificateRequest) ]
      val () = Harness.check "CERTIFICATE CHAIN is not PKCS7, even as legacy"
                 (P.kindOfLabelLegacy "CERTIFICATE CHAIN" = P.Other "CERTIFICATE CHAIN")
      val mixed = [ {label = "CERTIFICATE", der = "c1"},
                    {label = "PRIVATE KEY", der = "k"},
                    {label = "X509 CERTIFICATE", der = "old"},
                    {label = "CERTIFICATE", der = "c2"},
                    {label = "FOO", der = "f"} ]
      val () = Harness.checkStringList "ofKind Certificate"
                 (["c1", "c2"], P.ofKind P.Certificate mixed)
      val () = Harness.checkStringList "ofKind PrivateKey" (["k"], P.ofKind P.PrivateKey mixed)
      val () = Harness.checkStringList "ofKind (Other FOO)" (["f"], P.ofKind (P.Other "FOO") mixed)
      val () = Harness.checkStringList "ofKind (Other CERTIFICATE) matches nothing"
                 ([], P.ofKind (P.Other "CERTIFICATE") mixed)
      val () = Harness.checkStringList "ofKind: none" ([], P.ofKind P.Cms mixed)
    in
      ()
    end

  (* ---- regression tests for the review of this round -------------------- *)

  fun afterReview () =
    let
      fun check3 name ((lax, standard, strict), input) =
        let
          val standard = if standard = "=" then lax else standard
          val strict = if strict = "=" then standard else strict
          fun one (tag, mode, expected) =
            Harness.checkString (name ^ " [" ^ tag ^ "]")
              (expected, showResult (P.decodeResultWith mode input))
        in
          one ("lax", P.Lax, lax);
          one ("standard", P.Standard, standard);
          one ("strict", P.Strict, strict)
        end
      fun lay (n, reason) = "L" ^ Int.toString n ^ ":Layout(X: " ^ reason ^ ")"
      fun labelled (l, body) =
        "-----BEGIN " ^ l ^ "-----\n" ^ body ^ "\n-----END " ^ l ^ "-----\n"
      val good = fn l => P.encode {label = l, der = hex "aabb"}
      val not64 = "Base64 line is not 64 characters"
      val unpadded = "last Base64 line is not padded to a multiple of 4 characters"

      (* S1: decodeNext in a loop is linear. 200,000 blocks and then 24 MB
         of text: a decodeNext that copied the rest of the document on every
         call would move about 5,600 GB here (minutes even at memory-copy
         speed); reading it once is a fraction of a second. *)
      val _ = Harness.section "decodeNext: linear over a large document"
      val unit = "-----BEGIN X-----\nQUJD\n-----END X-----\n"
      val many = 200000
      val tailSize = 24000000
      val big =
        String.concat
          (List.tabulate (many, fn _ => unit)
           @ [CharVector.tabulate (tailSize, fn _ => #"x")])
      fun walk (rest, k, same) =
        case P.decodeNext rest of
            NONE => (k, same, rest)
          | SOME (b, rest') =>
              walk (rest', k + 1, same andalso b = {label = "X", der = "ABC"})
      val (count, same, rest) = walk (Substring.full big, 0, true)
      val () = Harness.checkInt "200,000 blocks read one at a time" (many, count)
      val () = Harness.check "every one decoded" same
      val () = Harness.checkInt "what is left is the text after the last block"
                 (tailSize, Substring.size rest)
      val () = Harness.checkInt "and is a slice of the document, not a copy"
                 (many * String.size unit, #2 (Substring.base rest))
      val () = Harness.checkInt "decode agrees on the count"
                 (many, length (P.decode big))

      val _ = Harness.section "decodeNext on substrings"
      val a = good "A"
      val b = good "B"
      fun showNext r =
        case r of
            NONE => "NONE"
          | SOME (blk, rest) =>
              showBlocks [blk] ^ " rest=" ^ String.toString (Substring.string rest)
      fun next name (expected, input) =
        Harness.checkString name
          (expected, showNext (P.decodeNext input) handle P.Pem m => "Pem:" ^ m)
      val ab = "junk\n" ^ a ^ b
      val () = next "a substring that starts inside the document"
                 ("B=aabb rest=", Substring.extract (ab, 5 + String.size a, NONE))
      val () = next "a substring that starts inside a block sees the next one"
                 ("B=aabb rest=", Substring.extract (ab, 10, NONE))
      val () = next "a substring that ends after the first block"
                 ("A=aabb rest=", Substring.substring (ab, 0, 5 + String.size a))
      val () = next "the end of the substring is the end of the input"
                 ("Pem:BEGIN B without matching END",
                  Substring.substring (ab, 5 + String.size a, String.size b - 3))
      val () = next "a substring that ends before any END line"
                 ("Pem:BEGIN A without matching END", Substring.substring (ab, 0, 30))
      val () = next "a substring that ends between CR and LF"
                 ("A=aabb rest=",
                  Substring.substring (swapEol "\r\n" a ^ "x", 0, String.size a + 2))
      val () = next "the empty substring" ("NONE", Substring.substring (ab, 7, 0))
      val () = Harness.check "the rest is a slice of the same string"
                 (case P.decodeNext (Substring.full ab) of
                      SOME (_, rest) =>
                        Substring.base rest =
                        (ab, 5 + String.size a, String.size b)
                    | NONE => false)
      val () = raisesPem "decodeFirst raises on a malformed first block"
                 ("invalid Base64 body in block X",
                  fn () => P.decodeFirst (block "!" ^ a))
      val () = Harness.check "decodeLenient on the same text does not"
                 (showLenient (P.decodeLenient (block "!" ^ a)) =
                  "A=aabb | L2:InvalidBody(X)")

      (* S2: Standard applies the `label` production of RFC 7468 figure 1 *)
      val _ = Harness.section "Standard: labels (RFC 7468 figure 1, label)"
      fun badLabel l =
        check3 ("label \"" ^ String.toString l ^ "\"")
          (("ok:" ^ l ^ "=000000", "L1:InvalidLabel(" ^ l ^ ")", "="),
           labelled (l, "AAAA"))
      val () = List.app badLabel ["A--B", "A  B", " A", "A-", "-A", "A -B", "A\127", "A\255", "A\tB"]
      fun goodLabel l =
        check3 ("label \"" ^ l ^ "\"") (("ok:" ^ l ^ "=000000", "=", "="), labelled (l, "AAAA"))
      val () = List.app goodLabel ["", "A-B", "A B-C D", "a.b!~", "X509 CRL"]
      val () = check3 "the label is reported before a fault in the body"
                 (("L2:InvalidBody(A--B)", "L1:InvalidLabel(A--B)", "="),
                  labelled ("A--B", "!!!!"))
      val () = raisesPem "decodeWith Standard: label"
                 ("label is not an RFC 7468 label: A--B",
                  fn () => P.decodeWith P.Standard (labelled ("A--B", "AAAA")))
      val () = Harness.checkString "lenient under Standard skips only that block"
                 ("A=aabb;C=aabb | L4:InvalidLabel(A--B)",
                  showLenient (P.decodeLenientWith P.Standard
                                 (good "A" ^ labelled ("A--B", "AAAA") ^ good "C")))
      val () =
        Harness.checkInt "Standard returns only valid labels (2000 documents)"
          (0, failures 2000
                (fn d =>
                   case P.decodeResultWith P.Standard d of
                       P.Ok bs => List.all (P.validLabel o #label) bs
                     | P.Error _ => true))
      val () =
        Harness.checkInt "Lax still takes every label decode took (2000 documents)"
          (0, failures 2000 (fn d => outcome (P.decodeWith P.Lax) d = refOutcome d))

      (* the documented places where the modes are not the RFC's figures *)
      val _ = Harness.section "documented departures from RFC 7468 section 3"
      val () = check3 "figure 2 allows a block on one line; here a boundary is a line"
                 (("L1:UnterminatedBlock(X-----AAAA-----END X)", "=", "="),
                  "-----BEGIN X-----AAAA-----END X-----")
      val () = check3 "vertical tab after BEGIN: not a boundary"
                 (("ok:", "=", "L1:BadBoundary(-----BEGIN X-----\\v)"),
                  "-----BEGIN X-----\v\nAAAA\n-----END X-----\n")
      val () = check3 "form feed after END: not a boundary"
                 (("L1:UnterminatedBlock(X)", "=", "="),
                  "-----BEGIN X-----\nAAAA\n-----END X-----\f\n")
      val () = check3 "form feed after END, a real END later"
                 (("L3:InvalidBody(X)", "=", lay (2, not64)),
                  "-----BEGIN X-----\nAAAA\n-----END X-----\f\n-----END X-----\n")
      val () = check3 "one Base64 character" (("L3:InvalidBody(X)", "=", lay (2, unpadded)), block "A")
      val () = check3 "padding alone" (("L3:InvalidBody(X)", "=", lay (2, unpadded)), block "=")
      val () = check3 "one pad where two are needed"
                 (("L3:InvalidBody(X)", "=", lay (2, unpadded)), block "AA=")
      val () = check3 "padding after a complete group"
                 (("L3:InvalidBody(X)", "=", lay (2, unpadded)), block "AAAA=")
      val () = check3 "figure 1 wants a line in the body; no line is the empty payload"
                 (("ok:X=", "=", lay (2, "empty Base64 body")),
                  "-----BEGIN X-----\n-----END X-----\n")
      val () = check3 "label mismatch is an error (RFC 7468 section 2 allows either)"
                 (("L3:LabelMismatch(X,Y)", "=", "="),
                  "-----BEGIN X-----\nAAAA\n-----END Y-----\n")

      (* N2: Strict does not pass over a damaged boundary line *)
      val _ = Harness.section "Strict: damaged boundary lines"
      val () = check3 "byte-order mark before BEGIN"
                 (("ok:", "=", "L1:BadBoundary(\\239\\187\\191-----BEGIN X-----)"),
                  "\239\187\191" ^ block "AAAA")
      val () = check3 "text after BEGIN on its line"
                 (("ok:", "=", "L1:BadBoundary(-----BEGIN X----- x)"),
                  "-----BEGIN X----- x\nAAAA\n-----END X-----\n")
      val () = check3 "BEGIN short of a hyphen at the end"
                 (("ok:", "=", "L1:BadBoundary(-----BEGIN X----)"),
                  "-----BEGIN X----\nAAAA\n-----END X-----\n")
      val () = check3 "BEGIN short of a hyphen at the start: its END line is reported"
                 (("ok:", "=", "L3:BadBoundary(-----END X-----)"),
                  "----BEGIN X-----\nAAAA\n-----END X-----\n")
      val () = check3 "END line after the block's END line"
                 (("ok:X=000000", "=", "L4:BadBoundary(-----END X-----)"),
                  block "AAAA" ^ "-----END X-----\n")
      val () = check3 "a boundary quoted in the text"
                 (("ok:X=000000", "=", "L1:BadBoundary(paste from -----BEGIN X----- on)"),
                  "paste from -----BEGIN X----- on\n" ^ block "AAAA")
      val () = check3 "the line is reported without its CRLF"
                 (("ok:", "=", "L2:BadBoundary(\\t-----BEGIN X-----)"),
                  "note\r\n\t-----BEGIN X-----\r\nAAAA\r\n")
      val () = check3 "hyphens and the words alone are text"
                 (("ok:X=000000", "=", "="),
                  "-----\nBEGIN and END\n----- BEGIN X-----\n-----BEGINX-----\n" ^ block "AAAA")
      val () = check3 "no trace of a boundary: no blocks, no error"
                 (("ok:", "=", "="), "AAAA\nnothing here\n")
      val () = check3 "spaces after BEGIN are still the layout rule"
                 (("ok:X=000000", "=", lay (1, "whitespace after the BEGIN boundary")),
                  "-----BEGIN X----- \nAAAA\n-----END X-----\n")
      val () = Harness.checkString "errorToString BadBoundary"
                 ("boundary line outside a block is not a BEGIN line: -----END X-----",
                  P.errorToString (P.BadBoundary "-----END X-----"))
      val () = raisesPem "decodeWith Strict raises it"
                 ("boundary line outside a block is not a BEGIN line:  -----BEGIN X-----",
                  fn () => P.decodeWith P.Strict (" " ^ block "AAAA"))
      val () = Harness.checkString "lenient under Strict resumes on the next line"
                 ("B=aabb | L1:BadBoundary( -----BEGIN X-----) L3:BadBoundary(-----END X-----)",
                  showLenient (P.decodeLenientWith P.Strict (" " ^ block "AAAA" ^ good "B")))
      fun noBadBoundary mode d =
        List.all (fn {error = P.BadBoundary _, ...} => false | _ => true)
                 (#2 (P.decodeLenientWith mode d))
      val () =
        Harness.checkInt "Lax and Standard never report BadBoundary (2000 documents)"
          (0, failures 2000 (fn d => noBadBoundary P.Lax d andalso noBadBoundary P.Standard d))
      val () =
        Harness.checkInt "Strict finds no block where Lax finds none (2000 documents)"
          (0, failures 2000
                (fn d =>
                   case (P.decodeLenientWith P.Strict d, P.decodeLenient d) of
                       ((s, _), (l, _)) => length s <= length l))

      (* N3: of several faults in a block, the earliest line is reported *)
      val _ = Harness.section "Standard and Strict: the earliest line at fault"
      val () = check3 "blank line 2, bad character line 4"
                 (("L4:InvalidBody(X)", "=", lay (2, "blank line in the Base64 body")),
                  block "\nAAAA\n!")
      val () = check3 "whitespace line 3, bad character line 4"
                 (("L4:InvalidBody(X)", lay (3, "whitespace inside a Base64 line"),
                   lay (2, not64)),
                  block "AAAA\nAA AA\n!")
      val () = check3 "space after BEGIN, everything else wrong too"
                 (("L2:InvalidBody(X)", "=", lay (1, "whitespace after the BEGIN boundary")),
                  "-----BEGIN X----- \n!\n\n-----END X----- ")
      val () = check3 "label and space after BEGIN: the label first"
                 (("ok:A--B=000000", "L1:InvalidLabel(A--B)", "="),
                  "-----BEGIN A--B----- \nAAAA\n-----END A--B-----\n")
      val () = check3 "short line 2, space after END line 4"
                 (("ok:X=000000000000", "=", lay (2, not64)),
                  "-----BEGIN X-----\nAAAA\nAAAA\n-----END X----- \n")
      val () = check3 "space after END and no line ending: the space first"
                 (("ok:X=000000", "=", lay (3, "whitespace after the END boundary")),
                  "-----BEGIN X-----\nAAAA\n-----END X----- ")
      val () = check3 "empty body and space after END: the body first"
                 (("ok:X=", "=", lay (2, "empty Base64 body")),
                  "-----BEGIN X-----\n-----END X----- \n")
      val a62 = rep (62, "A")
      val () = check3 "padding before the last line (line 2), Base64 after it (line 3)"
                 (("L3:InvalidBody(X)", "=", lay (2, "padding before the last Base64 line")),
                  block (a62 ^ "==\nAAAA"))
      val () = check3 "unused bits in the last line, after full lines"
                 (("ok:X=" ^ rep (48, "00") ^ "00", "=",
                   lay (3, "non-zero unused bits before the padding")),
                  block (rep (64, "A") ^ "\nAB=="))
      fun errorLine mode d =
        case P.decodeResultWith mode d of P.Ok _ => NONE | P.Error {line, ...} => SOME line
      fun noLater (SOME stricter, SOME laxer) = stricter <= laxer
        | noLater (NONE, SOME _) = false
        | noLater (_, NONE) = true
      val () =
        Harness.checkInt "a stricter mode never reports later (3000 documents)"
          (0, failures 3000
                (fn d =>
                   noLater (errorLine P.Strict d, errorLine P.Standard d)
                   andalso noLater (errorLine P.Standard d, errorLine P.Lax d)))
    in
      ()
    end

  fun run () =
    ( fixtures ()
    ; unchanged ()
    ; typedErrors ()
    ; modes ()
    ; helpers ()
    ; afterReview () )
end
