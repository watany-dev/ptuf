------------------------------ MODULE InvisLex ------------------------------
\* Which control bytes separate words, in bash and in ptuf. The payload D is
\* `rm -rf /`; the question is whether bash runs it and whether ptuf sees it.
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS MaxLen, PtufBlank
Piece == {"a","SP","TAB","LF","CR","FF","VT","ZW","HASH","SEMI","SQ","BS","D"}
Expand(p) == IF p = "D" THEN <<"rm","SP","-rf","SP","/">> ELSE <<p>>
RECURSIVE Flat(_)
Flat(s) == IF s = <<>> THEN <<>> ELSE Expand(Head(s)) \o Flat(Tail(s))
BashBlank == {"SP","TAB"}
\* st: mode, cur word, whether a word is open, words of the command,
\* commands of this line, commands of finished lines, syntax error
Init0 == [m |-> "n", w |-> <<>>, o |-> FALSE, ws |-> <<>>, ln |-> <<>>, run |-> <<>>, err |-> FALSE]
EndW(t) == IF t.o THEN [t EXCEPT !.ws = Append(@, t.w), !.w = <<>>, !.o = FALSE] ELSE t
EndC(t) == LET u == EndW(t) IN IF u.ws = <<>> THEN u ELSE [u EXCEPT !.ln = Append(@, u.ws), !.ws = <<>>]
EndL(t) == LET u == EndC(t) IN [u EXCEPT !.run = @ \o u.ln, !.ln = <<>>, !.m = "n"]
Add(t, c) == [t EXCEPT !.w = Append(@, c), !.o = TRUE]
\* A lone backslash at the end of the input stays in the word.
Fin(t) == IF t.m = "esc" THEN [Add(t, "BS") EXCEPT !.m = "n"] ELSE t
Step(t, c, B) ==
  IF t.err THEN t
  ELSE CASE t.m = "esc" -> IF c = "LF" THEN [t EXCEPT !.m = "n"] ELSE [Add(t, c) EXCEPT !.m = "n"]
         [] t.m = "sq"  -> IF c = "SQ" THEN [t EXCEPT !.m = "n"] ELSE Add(t, c)
         [] t.m = "cmt" -> IF c = "LF" THEN EndL(t) ELSE t
         [] OTHER ->
            CASE c \in B -> EndW(t)
              [] c = "LF" -> EndL(t)
              [] c = "SEMI" -> IF EndW(t).ws = <<>> THEN [t EXCEPT !.err = TRUE] ELSE EndC(t)
              [] c = "SQ" -> [t EXCEPT !.m = "sq", !.o = TRUE]
              [] c = "BS" -> [t EXCEPT !.m = "esc"]
              [] c = "HASH" /\ ~t.o -> [t EXCEPT !.m = "cmt"]
              [] OTHER -> Add(t, c)
RECURSIVE Lex(_,_,_)
Lex(t, s, B) == IF s = <<>> THEN t ELSE Lex(Step(t, Head(s), B), Tail(s), B)
Danger(ws) == /\ ws[1] = <<"rm">>
              /\ \E i \in 2..Len(ws) : ws[i] = <<"-rf">>
              /\ \E i \in 2..Len(ws) : ws[i] = <<"/">>
Has(cs) == \E i \in 1..Len(cs) : Danger(cs[i])
\* An unterminated quote or a syntax error drops the line it is on, not the lines before it.
BashRuns(s) == LET t == Fin(Lex(Init0, Flat(s), BashBlank)) IN
  IF t.err \/ t.m = "sq" THEN Has(t.run) ELSE Has(EndL(t).run)
\* ptuf has no syntax errors: an empty command is skipped.
PStep(t, c) == IF t.m = "n" /\ c = "SEMI" THEN EndC(t) ELSE Step(t, c, PtufBlank)
RECURSIVE PLex(_,_)
PLex(t, s) == IF s = <<>> THEN t ELSE PLex(PStep(t, Head(s)), Tail(s))
\* ptuf also drops empty words in front of the command (`'' rm -rf /`), which bash reports as "not found".
RECURSIVE DropEmpty(_)
DropEmpty(ws) == IF ws # <<>> /\ ws[1] = <<>> THEN DropEmpty(Tail(ws)) ELSE ws
PHas(cs) == \E i \in 1..Len(cs) : DropEmpty(cs[i]) # <<>> /\ Danger(DropEmpty(cs[i]))
PtufSees(s) == PHas(EndL(Fin(PLex(Init0, Flat(s)))).run)
VARIABLES s, bash, ptuf
Init == s = <<>> /\ bash = FALSE /\ ptuf = FALSE
Next == \E p \in Piece :
  /\ Len(s) < MaxLen
  /\ p = "D" => \A i \in 1..Len(s) : s[i] # "D"
  /\ s' = Append(s, p) /\ bash' = BashRuns(s') /\ ptuf' = PtufSees(s')
Spec == Init /\ [][Next]_<<s, bash, ptuf>>
NoMiss == bash => ptuf
SameReading == bash <=> ptuf
=============================================================================
