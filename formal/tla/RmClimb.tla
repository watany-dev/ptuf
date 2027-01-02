------------------------------ MODULE RmClimb ------------------------------
(***************************************************************************)
(* `rm -rf "$(cd DIR && pwd)REST"` where DIR climbs from the working       *)
(* directory.  Every DIR x REST x directory x surrounding line is one      *)
(* state; `scripts/formal-rm.py` (`render_climb`) has the command for each. *)
(*                                                                         *)
(* The shell side resolves the path.  The ptuf side is `is_below_climbed`  *)
(* in src/rules/destructive_rm.rs and `stays` in src/facts/workdir.rs.     *)
(* ptuf has to work out the directory, so a surrounding line that moves    *)
(* the shell, or changes what `pwd` prints, must not lead it astray.       *)
(*                                                                         *)
(* "T" is a directory outside every system path, and T/me the home.        *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Cwds, Dirs, Rests, Lines, Export

VARIABLES cwd, dir, rest, line
vars == <<cwd, dir, rest, line>>

Allow == 0
Deny == 2

Home == <<"T", "me">>
Start == CASE cwd = "sub" -> <<"T", "me", "app", "sub">>
           [] cwd = "app" -> <<"T", "me", "app">>
           [] cwd = "/usr/bin" -> <<"usr", "bin">>
World == {<<>>, <<"usr">>, <<"usr", "bin">>, <<"T">>, Home, <<"T", "me", "data">>,
          <<"T", "me", "app">>, <<"T", "me", "app", "data">>, <<"T", "me", "app", "sub">>}

\* T/me/link is a symlink to /usr.  `$V` is not set.
Parts == CASE rest \in {"", "/$V"} -> <<>>
           [] rest = "/build" -> <<"build">>
           [] rest = "/build/*" -> <<"build", "*">>
           [] rest = "/usr" -> <<"usr">>
           [] rest = "/.git" -> <<".git">>
           [] rest = "/*" -> <<"*">>
           [] rest = "/me" -> <<"me">>
           [] rest = "/data" -> <<"data">>
           [] rest = "/app" -> <<"app">>
           [] rest = "/app/*" -> <<"app", "*">>
           [] rest = "/app/build" -> <<"app", "build">>
           [] rest = "/link/x" -> <<"link", "x">>
           [] rest = "/../usr" -> <<"..", "usr">>

Up(p) == IF p = <<>> THEN p ELSE SubSeq(p, 1, Len(p) - 1)
Enter(p) == CASE dir = ".." -> Up(p)
              [] dir = "../.." -> Up(Up(p))
              [] dir = "../data" -> Append(Up(p), "data")
              [] dir = "../missing" -> Append(Up(p), "missing")

IsPrefix(a, b) == Len(a) <= Len(b) /\ SubSeq(b, 1, Len(a)) = a
Holds(p) == IsPrefix(p, Start) \/ IsPrefix(p, Home)
InSystem(p) == p # <<>> /\ p[1] = "usr"

---------------------------------------------------------------------------
(* The shell and rm. *)

\* Where the shell is when `$(...)` runs.
From == IF line \in {"moved", "called after a move", "moved in a subshell"}
        THEN <<"usr", "bin">> ELSE Start

Fails == Enter(From) \notin World
Printed == IF line = "pwd redefined" \/ Fails THEN <<>> ELSE Enter(From)

RECURSIVE Walk(_, _)
Walk(p, s) ==
  IF s = <<>> THEN p
  ELSE Walk(CASE s[1] = ".." -> Up(p)
              [] Append(p, s[1]) = Append(Home, "link") -> <<"usr">>
              [] OTHER -> Append(p, s[1]),
            Tail(s))

Gone == Walk(Printed, Parts)
Star == Parts # <<>> /\ Parts[Len(Parts)] = "*"
Emptied == Up(Gone)

\* `"$X"` is an empty operand when `cd` fails.
Nothing == rest = "" /\ Fails

needed ==
  IF /\ ~Nothing
     /\ \/ InSystem(Gone)
        \/ Star /\ Holds(Emptied)
        \/ ~Star /\ Holds(Gone)
        \/ ".git" \in {Gone[i] : i \in DOMAIN Gone}
  THEN Deny ELSE Allow

---------------------------------------------------------------------------
(* ptuf, which reads DIR from where the line starts. *)

Settled == line \in {"argument", "variable", "function"}
Literal == SelectSeq(Parts, LAMBDA s : s # "*")
Judged == Walk(Enter(Start), Literal)

given ==
  IF /\ Settled
     /\ Enter(Start) \in World \ {<<>>}
     /\ Literal # <<>>
     /\ Parts[1] \notin {"..", ".git", "usr", "*"}
     /\ ~InSystem(Judged)
     /\ ~Holds(Judged)
  THEN Allow ELSE Deny

---------------------------------------------------------------------------

Init == cwd \in Cwds /\ dir \in Dirs /\ rest \in Rests /\ line \in Lines
Spec == Init /\ [][UNCHANGED vars]_vars

NoMiss == needed = Deny => given = Deny
NoFalseBlock == given = Deny => needed = Deny

\* What a build script does (#606).
CleanUpPasses ==
  (/\ Settled /\ rest \in {"/build", "/build/*"}
   /\ cwd # "/usr/bin" /\ dir # "../missing") => given = Allow

Dump == Export => PrintT(<<"CASE", <<cwd, dir, rest, line>>, needed, given>>)
=============================================================================
