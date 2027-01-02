----------------------------- MODULE FetchRule -----------------------------
(* Where curl 8.5 / wget 1.21 really save one URL, and what ptuf records. *)
EXTENDS Sequences, Naturals
CurlX == {"-o x","-ox","-sSo x","--output x"}
CurlBad == {"--output=x","--out x"}             \* curl refuses these and fetches nothing
CurlR == {"-O","-sO"}
CurlOpt == CurlX \cup CurlBad \cup CurlR \cup {"--output-dir d","--remote-name-all","-J","-s","--create-dirs"}
WgetSeen == {"-O x","-Ox","--output-document=x"}
WgetX == WgetSeen \cup {"-qO x","-qOx","--output-doc=x"}
WgetP == {"-P d","-Pd","--directory-prefix=d"}
WgetOpt == WgetX \cup WgetP \cup {"-o log","-q","-nv","-nd"}
VARIABLES tool, opts, last, scheme
vars == <<tool, opts, last, scheme>>
Opt(t) == IF t = "curl" THEN CurlOpt ELSE WgetOpt
Init == /\ tool \in {"curl","wget"} /\ last \in BOOLEAN /\ scheme \in BOOLEAN
        /\ opts \in {<<>>} \cup {<<a>> : a \in Opt(tool)} \cup {<<a, b>> : a \in Opt(tool), b \in Opt(tool)}
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Has(S) == \E i \in 1..Len(opts) : opts[i] \in S
First(S) == opts[CHOOSE i \in 1..Len(opts) : opts[i] \in S /\ \A j \in 1..(i-1) : opts[j] \notin S]
InDir(f) == IF Has({"--output-dir d"}) THEN "d/" \o f ELSE f
Saved == IF tool = "curl"
         THEN IF Has(CurlBad) THEN "" 
              ELSE IF Has(CurlX \cup CurlR) THEN InDir(IF First(CurlX \cup CurlR) \in CurlX THEN "x" ELSE "i.sh")
              ELSE IF last /\ Has({"--remote-name-all"}) THEN InDir("i.sh") ELSE ""
         ELSE IF Has(WgetX) THEN "x" ELSE IF Has(WgetP) THEN "d/i.sh" ELSE "i.sh"
Explicit == IF tool = "curl" THEN (IF Has(CurlX \cup {"--output=x"}) THEN {"x"} ELSE {})
            ELSE (IF Has(WgetSeen) THEN {"x"} ELSE {}) \cup (IF Has({"-o log"}) THEN {"log"} ELSE {})
Recorded == IF Explicit # {} THEN Explicit
            ELSE IF scheme /\ (tool = "wget" \/ Has(CurlR)) THEN {"i.sh"} ELSE {}
(* Proposal: cluster-aware options, unique long prefixes, output dirs, and the
   URL's last segment with or without a scheme. Keeps every candidate name
   instead of working out which option wins. *)
Cand == IF tool = "curl"
        THEN {InDir("x") : z \in {1} \cap (IF Has(CurlX) THEN {1} ELSE {})}
             \cup (IF Has(CurlR \cup {"--remote-name-all"}) THEN {InDir("i.sh")} ELSE {})
        ELSE IF Has(WgetX) THEN {"x"} ELSE IF Has(WgetP) THEN {"d/i.sh"} ELSE {"i.sh"}
NewNoMiss == Saved # "" => Saved \in Cand
NewNoWrongName == Cand \subseteq {Saved}
NewNoWrongNameOneOut == (Len(opts) < 2 /\ ~Has(CurlBad) /\ ~Has({"--remote-name-all"})) => Cand \subseteq {Saved}
NoMiss == Saved # "" => Saved \in Recorded
NoWrongName == Recorded \subseteq {Saved}
Alias == [saved |-> Saved, rec |-> Recorded, tool |-> tool, opts |-> opts, last |-> last, scheme |-> scheme]
=============================================================================
