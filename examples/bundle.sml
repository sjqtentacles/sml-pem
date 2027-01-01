(* sml-pem bundle demo: split a CA bundle that has a damaged entry, count
   the certificates, and report the bad blocks with their line numbers. *)

val () = print "\nsml-pem bundle demo\n===================\n"

fun say s = print (s ^ "\n")

(* Pretend-DER payloads; real certificates would be a few hundred bytes. *)
fun payload (n, seed) =
  String.implode (List.tabulate (n, fn i => chr ((seed + 7 * i) mod 256)))

val bundle =
  String.concat
    [ "# Example Root CA\n",
      Pem.encode {label = "CERTIFICATE", der = payload (60, 1)},
      "\n# Damaged in transit\n",
      "-----BEGIN CERTIFICATE-----\n",
      "MIIBszCCAVmgAwIBAgIUQ2hlY2sgdGhlIGxpbmUgbnVtYmVyIQ\n",
      "****\n",
      "-----END CERTIFICATE-----\n",
      "\n# Example Intermediate CA (saved by an old tool: CRLF, no padding)\n",
      "-----BEGIN X509 CERTIFICATE-----\r\n",
      "AAECAwQFBgcICQ\r\n",
      "-----END X509 CERTIFICATE-----\r\n",
      "\n# Truncated download\n",
      "-----BEGIN CERTIFICATE-----\n",
      "MIIBszCCAVmgAwIBAgIU\n",
      "\n# Example Leaf\n",
      Pem.encode {label = "CERTIFICATE", der = payload (50, 9)},
      Pem.encode {label = "PRIVATE KEY", der = payload (20, 3)} ]

(* decode stops at the first problem ... *)
val () =
  say ("decode        : " ^
       (Int.toString (length (Pem.decode bundle)) ^ " blocks"
        handle Pem.Pem msg => "raised Pem \"" ^ msg ^ "\""))

(* ... decodeResult says where it is ... *)
val () =
  case Pem.decodeResult bundle of
      Pem.Ok blocks => say ("decodeResult  : " ^ Int.toString (length blocks) ^ " blocks")
    | Pem.Error {line, error} =>
        say ("decodeResult  : line " ^ Int.toString line ^ ": " ^
             Pem.errorToString error)

(* ... and decodeLenient keeps everything that is intact. *)
val (blocks, problems) = Pem.decodeLenient bundle
val () = say ("decodeLenient : " ^ Int.toString (length blocks) ^ " good blocks, " ^
              Int.toString (length problems) ^ " bad")
val () =
  List.app
    (fn {label, der} =>
       say ("  ok   " ^ label ^ " (" ^ Int.toString (size der) ^ " bytes)"))
    blocks
val () =
  List.app
    (fn {line, error} =>
       say ("  bad  line " ^ Int.toString line ^ ": " ^ Pem.errorToString error))
    problems

(* Select by kind rather than by comparing label strings. *)
val () = say ""
val () = say ("certificates (exact label)   : " ^
              Int.toString (length (Pem.ofKind Pem.Certificate blocks)))
val () = say ("certificates (legacy labels) : " ^
              Int.toString
                (length (List.filter
                           (fn {label, ...} =>
                              Pem.kindOfLabelLegacy label = Pem.Certificate)
                           blocks)))
val () = say ("private keys                 : " ^
              Int.toString (length (Pem.ofKind Pem.PrivateKey blocks)))
val () =
  case Pem.find "PRIVATE KEY" blocks of
      SOME {der, ...} => say ("find \"PRIVATE KEY\"           : " ^
                              Int.toString (size der) ^ " bytes")
    | NONE => say "find \"PRIVATE KEY\"           : none"

(* The same bundle under the stricter grammars of RFC 7468 section 3. *)
val () = say ""
fun count (name, mode) =
  let val (good, bad) = Pem.decodeLenientWith mode bundle
  in
    say (name ^ ": " ^ Int.toString (length good) ^ " accepted, " ^
         Int.toString (length bad) ^ " rejected");
    List.app
      (fn {line, error} =>
         say ("    line " ^ Int.toString line ^ ": " ^ Pem.errorToString error))
      bad
  end
val () = count ("Lax     ", Pem.Lax)
val () = count ("Standard", Pem.Standard)
val () = count ("Strict  ", Pem.Strict)

(* Rewrite the good blocks in canonical form. *)
val clean = Pem.encodeMany blocks
val () = say ""
val () = say ("rewritten bundle: " ^
              Int.toString (length (Pem.decodeWith Pem.Strict clean)) ^
              " blocks, all accepted by Strict")

(* One block at a time: decodeNext hands back the rest as a substring of the
   same text, so the loop does not copy the document. *)
fun labels (rest, acc) =
  case Pem.decodeNext rest of
      NONE => List.rev acc
    | SOME ({label, ...}, rest') => labels (rest', label :: acc)
val () = say ("one at a time   : " ^
              String.concatWith ", " (labels (Substring.full clean, [])))

(* Strict does not pass over a BEGIN line it cannot read (here: a UTF-8
   byte-order mark in front of it); the other modes see no block. *)
val marked = "\239\187\191" ^ Pem.encode {label = "PUBLIC KEY", der = payload (30, 5)}
val () =
  List.app
    (fn (name, mode) =>
       say (name ^ " with a byte-order mark: " ^
            (case Pem.decodeResultWith mode marked of
                 Pem.Ok blocks => Int.toString (length blocks) ^ " blocks, no error"
               | Pem.Error {line, error = Pem.BadBoundary _} =>
                   "line " ^ Int.toString line ^ ": not a BEGIN line"
               | Pem.Error {line, error} =>
                   "line " ^ Int.toString line ^ ": " ^ Pem.errorToString error)))
    [("Lax   ", Pem.Lax), ("Strict", Pem.Strict)]
