------------------------------ MODULE ShellCond -----------------------------
(***************************************************************************)
(* Whether a `(#` opens a group with a comment in it, or is part of a      *)
(* pattern in `[[ ... ]]`.  Who gets it wrong reads the quotes after it    *)
(* the wrong way round, and the commands in them are not seen.             *)
(*                                                                         *)
(* A case is a line of up to MaxLen words, then one of two probes:         *)
(*   "comment": (# '<nl>hit<nl># '<nl>)   runs hit if `#` is a comment     *)
(*   "pattern": (#) ]]; hit               runs hit if `(#)` is a pattern   *)
(*                                                                         *)
(* The shell side is bash and zsh: a line runs when either runs it.  It    *)
(* says more lines run than they accept, never fewer.                      *)
(* `scripts/formal-shell.py` checks both sides against the programs.       *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Words, MaxLen, Fixed, Export

VARIABLES line, probe
vars == <<line, probe>>

Init == /\ line \in UNION {[1..n -> Words] : n \in 1..MaxLen}
        /\ probe \in {"comment", "pattern"}
Spec == Init /\ [][UNCHANGED vars]_vars

Operators == {";", "&&", "|"}
Last == line[Len(line)]

\* Where a word stands: "command" (a reserved word counts), "named" (after an
\* assignment or a redirect, where it does not) or "argument".
Next(at, word) ==
  CASE word \in Operators -> "command"
    [] at = "command" /\ word \in {"if", "!"} -> "command"
    [] at # "argument" /\ word \in {"X=1", ">f"} -> "named"
    [] OTHER -> "argument"

\* bash, after the line: where the next word stands, or "in" a condition, or
\* "error".
RECURSIVE Shell(_, _)
Shell(i, at) ==
  IF i > Len(line) THEN at
  ELSE LET word == line[i] IN
    Shell(i + 1, CASE at = "error" -> at
                   [] at = "in" /\ word = "|" /\ line[i - 1] = "=~" -> at
                   [] at = "in" /\ word \in {";", "|"} -> "error"
                   [] at = "in" -> IF word = "]]" THEN "command" ELSE at
                   [] at = "command" /\ word = "[[" -> "in"
                   [] OTHER -> Next(at, word))
shell == Shell(1, "command")

ShellReads ==
  CASE shell = "error" -> "error"
    [] shell # "in" -> "comment"
    [] Last \in {"=~", "|"} -> "pattern"
    [] Last \in {"[[", "!", "&&"} -> "comment"
    [] OTHER -> "error"

\* To zsh a `(` after a command name matches files. bash rejects it.
IsGlob(at) == at \in {"argument", "named"}

\* ptuf: `tokenize` in src/facts/shell.rs. Before the fix any `[[`, quoted or
\* not, started a condition, and only `]]` ended it.
RECURSIVE Ptuf(_, _)
Ptuf(i, at) ==
  IF i > Len(line) THEN at
  ELSE LET word == line[i] IN
    Ptuf(i + 1, CASE ~Fixed /\ word \in {"[[", "'[['"} -> "in"
                  [] at = "in" /\ (word = "]]" \/ (Fixed /\ word = ";")) -> "command"
                  [] at = "in" \/ (at = "command" /\ word = "[[") -> "in"
                  [] OTHER -> Next(at, word))
ptuf == Ptuf(1, "command")

\* `opens_pattern_group`. The probe follows an operator without a blank.
PtufReads ==
  IF ptuf = "in" /\ (Last = "=~" \/ Last \in {";", "|"}) THEN "pattern" ELSE "comment"

runs == ShellReads = probe \/ (probe = "pattern" /\ IsGlob(shell))
\* It asks where the shells disagree.
sees == PtufReads = probe \/ (Fixed /\ IsGlob(ptuf))

NoMiss == runs => sees
\* Without the globs of zsh.
NoMissInBash == ShellReads = probe => sees

Dump == Export => PrintT(<<"CASE", Append(line, probe),
                           IF runs THEN 1 ELSE 0, IF sees THEN 1 ELSE 0>>)
=============================================================================
