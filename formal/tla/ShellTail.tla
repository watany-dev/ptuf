----------------------------- MODULE ShellTail ------------------------------
(***************************************************************************)
(* The operands of a command line that may end in a backslash.  bash keeps *)
(* a backslash with nothing after it, zsh drops it.                        *)
(*                                                                         *)
(* A case is the text after `hit `.  `scripts/formal-shell.py` checks it   *)
(* against ptuf, bash and zsh.                                             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Chars, MaxLen, Fixed, Export

VARIABLE text

Init == text \in UNION {[1..n -> Chars] : n \in 1..MaxLen}
Spec == Init /\ [][UNCHANGED text]_text

Char(c) == IF c = "backslash" THEN "\\" ELSE c

\* The words of `text`, or <<"error">> for an open quote. `word` is the one
\* being read and `open` whether there is one.
RECURSIVE Read(_, _, _, _, _, _)
Read(i, word, open, quoted, drops, words) ==
  LET done == IF open THEN Append(words, word) ELSE words IN
  IF i > Len(text) THEN IF quoted THEN <<"error">> ELSE done
  ELSE LET c == text[i] IN
    CASE quoted /\ c = "'" -> Read(i + 1, word, TRUE, FALSE, drops, words)
      [] quoted -> Read(i + 1, word \o Char(c), TRUE, TRUE, drops, words)
      [] c = "'" -> Read(i + 1, word, TRUE, TRUE, drops, words)
      [] c = " " -> Read(i + 1, "", FALSE, FALSE, drops, done)
      [] c = "backslash" /\ i < Len(text) ->
           Read(i + 2, word \o Char(text[i + 1]), TRUE, FALSE, drops, words)
      [] c = "backslash" /\ drops -> Read(i + 1, word, TRUE, FALSE, drops, words)
      [] OTHER -> Read(i + 1, word \o Char(c), TRUE, FALSE, drops, words)

Bash == Read(1, "", FALSE, FALSE, FALSE, <<>>)
Zsh == Read(1, "", FALSE, FALSE, TRUE, <<>>)
HasRoot(words) == \E i \in 1..Len(words) : words[i] = "/"

runs == HasRoot(Bash) \/ HasRoot(Zsh)
sees == HasRoot(Bash) \/ (Fixed /\ HasRoot(Zsh))

NoMiss == runs => sees

Dump == Export => PrintT(<<"CASE", text, IF runs THEN 1 ELSE 0, IF sees THEN 1 ELSE 0>>)
=============================================================================
