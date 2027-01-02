---------------------------- MODULE AliasChain ----------------------------
(***************************************************************************)
(* Aliases that stand for other aliases: every line of three definitions   *)
(* and a call                                                              *)
(*                                                                         *)
(*     alias a='L W T'; alias b='L W T'; alias c='L W T'; CALL /usr        *)
(*                                                                         *)
(* where `L` is nothing or `true; `, `W` is an alias or `rm -rf`, and `T`  *)
(* is nothing or a blank, after which the shell expands the next word too. *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks `needed` against bash and `given` against *)
(* ptuf (`run_alias` in src/facts/streams.rs).                             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Leads, Words, Tails, Calls, Depths, Export

VARIABLES values, call
vars == <<values, call>>

Allow == 0
Ask == 1
Deny == 2

Names == {"a", "b", "c"}
Init == /\ values \in [1..3 -> Leads \X Words \X Tails]
        /\ call \in Calls
Spec == Init /\ [][UNCHANGED vars]_vars

Value(name) == values[CASE name = "a" -> 1 [] name = "b" -> 2 [] name = "c" -> 3]
Typed == (IF call = "a" THEN <<"a">> ELSE <<"a", call>>) \o <<"/usr">>

-----------------------------------------------------------------------------
(* The shell rewrites the text from left to right.  A word comes with the  *)
(* aliases it is a part of, which are not expanded in it again.  The blank *)
(* at the end of an alias inside another one has no effect.                *)
Blank == <<" ", {}>>
Text(name, active) ==
  LET value == Value(name)
      word(w) == <<w, active \cup {name}>>
  IN (IF value[1] = "" THEN <<>> ELSE <<word("true"), word(";")>>)
     \o <<word(value[2])>> \o (IF value[3] = "" \/ active # {} THEN <<>> ELSE <<Blank>>)

RECURSIVE Rewrite(_, _)
Rewrite(text, expands) ==
  IF text = <<>> THEN <<>>
  ELSE LET word == text[1][1]
           rest == Tail(text)
       IN IF word = " " THEN Rewrite(rest, TRUE)
          ELSE IF word = ";" THEN <<word>> \o Rewrite(rest, TRUE)
          ELSE IF expands /\ word \in Names \ text[1][2]
               THEN Rewrite(Text(word, text[1][2]) \o rest, TRUE)
          ELSE <<word>> \o Rewrite(rest, FALSE)

Runs(words) ==
  \E i \in 1..Len(words):
    /\ words[i] = "rm"
    /\ i = 1 \/ words[i - 1] = ";"
    /\ \A j \in i..Len(words): words[j] # ";"     \* `/usr` is the last word

needed == IF Runs(Rewrite([i \in 1..Len(Typed) |-> <<Typed[i], {}>>], TRUE))
          THEN Deny ELSE Allow

-----------------------------------------------------------------------------
(* ptuf puts the value in front of the other words and reads the result as *)
(* new commands.  When the value ends in a blank it also reads it with the *)
(* next words expanded.  An unknown command with `rm -rf /usr` among its   *)
(* words is asked about.                                                   *)
Plain(name) == (IF Value(name)[1] = "" THEN <<>> ELSE <<"true", ";">>)
               \o <<Value(name)[2]>>

\* A next word is expanded until its first word is no alias.
RECURSIVE Deep(_, _)
Deep(name, active) ==
  LET value == Value(name)
  IN IF value[1] = "" /\ value[2] \in Names \ (active \cup {name})
     THEN Deep(value[2], active \cup {name}) ELSE Plain(name)

RECURSIVE Called(_, _, _)
Called(code, blank, args) ==
  IF blank /\ args # <<>> /\ args[1] \in Names
  THEN Called(code \o Deep(args[1], {}), Value(args[1])[3] # "", Tail(args))
  ELSE code \o args

Worst(levels) == CHOOSE l \in levels: \A m \in levels: m <= l

RECURSIVE Found(_, _)
Found(code, calls) ==
  Worst({Allow} \cup {
    LET ends == {j \in i..Len(code): code[j] = ";"}
        last == IF ends = {} THEN Len(code)
                ELSE (CHOOSE j \in ends: \A k \in ends: j <= k) - 1
        args == SubSeq(code, i + 1, last)
        word == code[i]
        handed == \E j, k \in 1..Len(args): j < k /\ args[j] = "rm" /\ args[k] = "/usr"
    IN Worst({IF word = "rm" /\ "/usr" \in {args[k]: k \in 1..Len(args)} THEN Deny
              ELSE IF handed THEN Ask ELSE Allow}
             \cup (IF word \in Names \ {calls[k]: k \in 1..Len(calls)}
                      /\ \E depth \in Depths: Len(calls) < depth
                   THEN {Found(new, Append(calls, word)):
                           new \in {Called(Plain(word), FALSE, args),
                                   Called(Plain(word), Value(word)[3] # "", args)}}
                   ELSE {})):
    i \in {n \in 1..Len(code): n = 1 \/ code[n - 1] = ";"}})

given == Found(Typed, <<>>)

NoMiss == needed = Deny => given = Deny
\* A blank at the end of an alias inside another one is read both ways.
NoFalseBlock == given = Deny => needed = Deny \/ \E i \in 1..3: values[i][3] # ""

Dump == Export => PrintT(<<"CASE", values[1] \o values[2] \o values[3] \o <<call>>, needed, given>>)
=============================================================================
