------------------------------ MODULE GitState ------------------------------
(***************************************************************************)
(* What one git command line leaves behind for the next: the checked-out   *)
(* branch, the working directory, exported variables and repository config. *)
(* Two repositories, `a` (where ptuf runs) and `b`; `main` is protected in *)
(* both.  `a` starts on `start`, `b` on `main`.  Every sequence of at most *)
(* MaxLen steps is one state.                                              *)
(*                                                                         *)
(* git judges each step by the state when it runs.  ptuf reads the branch  *)
(* of `a` once, before the first step, and each command by its own words   *)
(* and the variables exported and the aliases stored on the same line;     *)
(* `seen` is `husky` without `unset`.                                      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Steps, MaxLen, Export

VARIABLES start, steps, branch, cwd, husky, seen, alias, needed, given
vars == <<start, steps, branch, cwd, husky, seen, alias, needed, given>>

Repos == {"a", "b"}
Allow == 0
Ask == 1
Deny == 2
Max(x, y) == IF x > y THEN x ELSE y

Reset(repo) == IF branch[repo] = "main" THEN Deny ELSE Ask

Effect(s) ==
  CASE s = "git reset --hard" -> Reset(cwd)
    [] s = "git -C ../b reset --hard" -> Reset("b")
    [] s = "git -C ../a reset --hard" -> Reset("a")
    [] s \in {"git push --force", "git -c alias.p='push --force' p"} -> Deny
    [] s = "git p" -> CASE alias[cwd] = "push" -> Deny
                        [] alias[cwd] = "reset" -> Reset(cwd)
                        [] OTHER -> Allow
    [] s = "HUSKY=0 git commit --allow-empty -m x" -> Deny
    [] s = "git commit --allow-empty -m x" -> IF husky = "exported" THEN Deny ELSE Allow
    [] OTHER -> Allow

(* A stored alias is judged where it is defined; `git p` adds nothing to that. *)
Reading(s) ==
  CASE s \in {"git reset --hard", "git -C ../b reset --hard", "git -C ../a reset --hard",
              "git config alias.p 'reset --hard'"} ->
         IF start = "main" THEN Deny ELSE Ask
    [] s \in {"git push --force", "HUSKY=0 git commit --allow-empty -m x",
              "git config alias.p 'push --force'", "git -c alias.p='push --force' p"} -> Deny
    [] s = "git commit --allow-empty -m x" -> IF seen = "exported" THEN Deny ELSE Allow
    [] OTHER -> Allow

Init == /\ start \in {"feat", "main"}
        /\ branch = [r \in Repos |-> IF r = "a" THEN start ELSE "main"]
        /\ steps = <<>> /\ cwd = "a" /\ husky = "unset" /\ seen = "unset"
        /\ alias = [r \in Repos |-> "none"]
        /\ needed = Allow /\ given = Allow

Run(s) ==
  /\ Len(steps) < MaxLen
  /\ steps' = Append(steps, s)
  /\ needed' = Max(needed, Effect(s))
  /\ given' = Max(given, Reading(s))
  /\ branch' = CASE s = "git switch main" -> [branch EXCEPT ![cwd] = "main"]
                 [] s = "git switch feat" -> [branch EXCEPT ![cwd] = "feat"]
                 [] OTHER -> branch
  /\ cwd' = CASE s = "cd ../b" -> "b" [] s = "cd ../a" -> "a" [] OTHER -> cwd
  /\ husky' = CASE s = "export HUSKY=0" -> "exported"
                [] s = "unset HUSKY" -> "unset"
                [] s = "HUSKY=0" /\ husky = "unset" -> "shell"
                [] OTHER -> husky
  /\ seen' = CASE s = "export HUSKY=0" -> "exported"
               [] s = "HUSKY=0" /\ seen = "unset" -> "shell"
               [] OTHER -> seen
  /\ alias' = CASE s = "git config alias.p 'push --force'" -> [alias EXCEPT ![cwd] = "push"]
                [] s = "git config alias.p 'reset --hard'" -> [alias EXCEPT ![cwd] = "reset"]
                [] s = "git config --unset alias.p" -> [alias EXCEPT ![cwd] = "none"]
                [] OTHER -> alias
  /\ UNCHANGED start

Next == \E s \in Steps : Run(s)
Spec == Init /\ [][Next]_vars

NoMiss == needed <= given
NoFalseBlock == given <= needed

Dump == Export => PrintT(<<"CASE", start, steps, needed, given>>)
=============================================================================
