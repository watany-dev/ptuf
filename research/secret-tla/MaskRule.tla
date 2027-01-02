------------------------------ MODULE MaskRule ------------------------------
\* The redactor's value regex against the shell's own idea of one word.
EXTENDS Sequences, Integers
CONSTANT ShellWord   \* FALSE: today's regexes; TRUE: end the value where the shell ends the word
Carrier == {"env","export","flag","flageq","curl","mysql","login","npm","url"}
Piece == {"bare","sq","dq","dqesc","escsp","escsemi","ansi"}
At(p) == CASE p = "bare" -> <<"S">> [] p = "sq" -> <<"'","S"," ","S","'">> [] p = "dq" -> <<"Q","S"," ","S","Q">>
  [] p = "dqesc" -> <<"Q","S","B","Q","S","Q">> [] p = "escsp" -> <<"S","B"," ","S">>
  [] p = "escsemi" -> <<"S","B",";","S">> [] OTHER -> <<"$","'","S","B","'","S","'">>
RECURSIVE Flat(_)
Flat(w) == IF w = <<>> THEN <<>> ELSE At(Head(w)) \o Flat(Tail(w))
\* index of the last atom a run of atoms outside `stop` reaches, from i
RECURSIVE Run(_,_,_)
Run(a, i, stop) == IF i > Len(a) \/ a[i] \in stop THEN i-1 ELSE Run(a, i+1, stop)
Value(a) == IF a[1] \in {"'","Q"} /\ Run(a, 2, {a[1]}) < Len(a) THEN Run(a, 2, {a[1]}) + 1
            ELSE Run(a, 1, {" ", ";"})
Curl(a) == Run(a, 1, {" ", ";", "'", "Q"})
Url(a) == IF \E i \in DOMAIN a : a[i] = " " THEN 0 ELSE Len(a)
\* the shell: where does the word starting at 1 end?
RECURSIVE Lex(_,_,_)
Lex(a, i, m) == IF i > Len(a) THEN Len(a) ELSE LET c == a[i] IN
  CASE m = "n" /\ c = "B" -> Lex(a, i+2, m)
    [] m = "n" /\ c = "$" /\ i < Len(a) /\ a[i+1] = "'" -> Lex(a, i+2, "a")
    [] m = "n" /\ c = "'" -> Lex(a, i+1, "s") [] m = "n" /\ c = "Q" -> Lex(a, i+1, "d")
    [] m = "n" /\ c \in {" ", ";"} -> i-1
    [] m = "s" /\ c = "'" -> Lex(a, i+1, "n")
    [] m \in {"d","a"} /\ c = "B" -> Lex(a, i+2, m)
    [] m = "d" /\ c = "Q" -> Lex(a, i+1, "n") [] m = "a" /\ c = "'" -> Lex(a, i+1, "n")
    [] OTHER -> Lex(a, i+1, m)
VARIABLES carrier, word, kept
Masked(c, a) == IF ShellWord THEN Lex(a, 1, "n") ELSE CASE c = "curl" -> Curl(a) [] c = "url" -> Url(a) [] OTHER -> Value(a)
Kept(c, w) == LET a == Flat(w) n == Masked(c, a) IN \E i \in DOMAIN a : i > n /\ a[i] = "S"
Init == /\ carrier \in Carrier /\ word \in UNION {[1..n -> Piece] : n \in 1..3} /\ kept = Kept(carrier, word)
Next == UNCHANGED <<carrier, word, kept>>
Spec == Init /\ [][Next]_<<carrier, word, kept>>
NothingKept == ~kept
=============================================================================
