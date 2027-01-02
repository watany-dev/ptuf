------------------------------ MODULE GitWords ------------------------------
(***************************************************************************)
(* When src/rules/git/reading.rs may trust the words it sees.  The line    *)
(* `git commit WORDS` holds literal words and variables; git runs once per *)
(* value, with the words the shell makes of them.  ptuf sees `$v` as       *)
(* written and every value of a loop variable `$f` side by side, and may   *)
(* not know an option (`--new`), which then may or may not take a value.   *)
(*                                                                         *)
(* NoMiss: a line stopped for the presence of `--no-verify` is let through *)
(* only if no run skips the hooks.                                         *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS MaxLen,
  LiteralOnly,  \* read the words only if the shell rewrites none of them
  ListedOnly    \* give up on an option that is not listed

VARIABLE line

Loop == <<"-m", "--no-verify">>
Words == {"-m", "--no-verify", "--verify", "--", "x", "--new", "$v", "$f"}

(* Unquoted, `$v` may also be no word or several. *)
Unknown == {<<>>, <<"x">>, <<"-m">>, <<"--">>, <<"--verify">>, <<"x", "x">>}

RECURSIVE Expand(_, _, _), Seen(_), Skips(_, _, _)
Expand(ws, v, f) ==
  IF ws = <<>> THEN <<>>
  ELSE (CASE Head(ws) = "$v" -> v [] Head(ws) = "$f" -> <<f>> [] OTHER -> <<Head(ws)>>)
       \o Expand(Tail(ws), v, f)
Seen(ws) ==
  IF ws = <<>> THEN <<>>
  ELSE (IF Head(ws) = "$f" THEN Loop ELSE <<Head(ws)>>) \o Seen(Tail(ws))

(* git's walk: whether the hooks are off at the end. *)
Skips(ws, off, newTakes) ==
  IF ws = <<>> THEN off
  ELSE CASE Head(ws) = "--" -> off
         [] Head(ws) = "-m" \/ (Head(ws) = "--new" /\ newTakes) ->
              Len(ws) > 1 /\ Skips(Tail(Tail(ws)), off, newTakes)
         [] Head(ws) = "--no-verify" -> Skips(Tail(ws), TRUE, newTakes)
         [] Head(ws) = "--verify" -> Skips(Tail(ws), FALSE, newTakes)
         [] OTHER -> Skips(Tail(ws), off, newTakes)

InSeq(w, ws) == \E i \in DOMAIN ws : ws[i] = w
Present == InSeq("--no-verify", Seen(line))
Trusted == /\ LiteralOnly => ~InSeq("$v", line) /\ ~InSeq("$f", line)
           /\ ListedOnly => ~InSeq("--new", line)
Stopped == Present /\ ~(Trusted /\ ~Skips(Seen(line), FALSE, FALSE))

Init == line = <<>>
Next == Len(line) < MaxLen /\ \E w \in Words : line' = Append(line, w)
Spec == Init /\ [][Next]_line

NoMiss ==
  Present /\ (\E v \in Unknown, f \in {Loop[1], Loop[2]}, takes \in BOOLEAN :
                Skips(Expand(line, v, f), FALSE, takes))
    => Stopped
=============================================================================
