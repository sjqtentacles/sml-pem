(* sml-pem demo: encode a DER payload into a PEM block, decode it back, then
   parse a two-block document and show that a malformed block is rejected. *)

fun line s = print (s ^ "\n")

fun toHex s =
  String.concat
    (List.map
       (fn c =>
          let val n = ord c
              fun d n = String.sub ("0123456789abcdef", n)
          in String.implode [d (n div 16), d (n mod 16)] end)
       (explode s))

(* A short pretend-DER payload (raw bytes, one byte per char). *)
val der = String.implode (List.tabulate (48, fn i => chr (i mod 256)))

val () = line "sml-pem demo"
val () = line "============"

val pem = Pem.encode {label = "CERTIFICATE", der = der}
val () = line "encode {label=\"CERTIFICATE\", der=<48 bytes>}:"
val () = print pem

val () =
  case Pem.decode pem of
      [{label, der = d}] =>
        ( line ("decode -> label   : " ^ label)
        ; line ("decode -> der hex : " ^ toHex d)
        ; line ("round-trip ok     : " ^ Bool.toString (d = der)) )
    | _ => line "decode -> unexpected block count"

val () = line ""
val () = line "two-block document:"
val doc =
  Pem.encode {label = "CERTIFICATE", der = "\001\002\003"} ^
  Pem.encode {label = "RSA PRIVATE KEY", der = "\004\005\006\007"}
val () =
  List.app
    (fn {label, der = d} =>
       line ("  block: " ^ label ^ "  (" ^ Int.toString (size d) ^ " bytes)"))
    (Pem.decode doc)

val () = line ""
val () = line "malformed block (BEGIN without END):"
val () =
  line ("  decode result    : " ^
        (Int.toString (length (Pem.decode "-----BEGIN CERTIFICATE-----\nAAAA\n"))
         handle Pem.Pem msg => "rejected (" ^ msg ^ ")"))
