--------------------------- MODULE GitPathspec ---------------------------
(***************************************************************************)
(* Which files `git checkout` / `git rm` and the other commands that take  *)
(* a path write, as git resolves the command line, against what            *)
(* src/self_paths.rs (`git_bases`, `git_writes`) makes of the same words.  *)
(*                                                                         *)
(*   cd CWD && git -C DIR .. --work-tree DIR VERB -- PATHSPEC              *)
(*                                                                         *)
(* Like DecisionPipeline, the model has no dynamics: Init enumerates every *)
(* command in the bound. Symlinks, wildcards and the index are left out:   *)
(* the test git_pathspecs_agree_with_git_exhaustively covers the first two *)
(* and checks the implementation against git itself.                       *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    Verbs,          \* the git commands to enumerate
    Listed,         \* {TRUE} = PATHSPEC comes from --pathspec-from-file
    FollowDirs,     \* TRUE = -C / --work-tree move the base (#410)
    DirCoversFiles, \* TRUE = a directory stands for what is under it (#410)
    OneBase,        \* TRUE = cwd or work tree, FALSE = always both
    ReadExclude     \* TRUE = `:!x` alone selects the rest of the tree

\* A path is the sequence of its components from the root.
Repo == <<"repo">>
Guarded == <<"repo", ".claude">>
Target == <<"repo", ".claude", "settings.json">>

Cwds == {<<>>, Repo, Guarded, <<"repo", "sub">>, <<"repo", ".claude", "sub">>}
\* Relative words, as component sequences. <<>> is `.`.
Dirs == {<<>>, <<"..">>, <<".claude">>, <<"sub">>, <<"repo">>, <<"..", ".claude">>}
Changes == {<<>>} \cup {<<d>> : d \in Dirs} \cup {<<d, e>> : d, e \in Dirs}
None == <<"none">>
Specs == Dirs \cup {
    <<"settings.json">>, <<".claude", "settings.json">>,
    <<"..", "settings.json">>, <<"..", ".claude", "settings.json">>,
    <<"sub", "..", ".claude">>, <<".claude", "..">>}

VARIABLES cwd, changes, workTree, spec, top, exclude, verb, fromTop, listed
vars == <<cwd, changes, workTree, spec, top, exclude, verb, fromTop, listed>>

Init ==
    /\ cwd \in Cwds
    /\ changes \in Changes
    /\ workTree \in Dirs \cup {None}
    /\ spec \in Specs
    /\ top \in BOOLEAN       \* :/PATH
    /\ exclude \in BOOLEAN   \* :!PATH, and nothing else
    /\ verb \in Verbs
    /\ listed \in Listed
    /\ listed => verb \in {"checkout", "rm", "stash"}
    \* `checkout-index` takes file names, not pathspecs.
    /\ verb = "checkout-index" => ~top /\ ~exclude
    \* Whether exclusions alone select from the top of the tree or from the
    \* cwd: `git rm` and `git clean` do the latter, other commands depend on
    \* the version.
    /\ fromTop \in IF exclude /\ verb \notin {"rm", "clean"} THEN BOOLEAN ELSE {FALSE}

Spec == Init /\ [][UNCHANGED vars]_vars

---------------------------------------------------------------------------
RECURSIVE Go(_, _)
Go(dir, word) ==
    IF word = <<>> THEN dir
    ELSE Go(IF Head(word) # ".." THEN Append(dir, Head(word))
            ELSE IF dir = <<>> THEN dir
            ELSE SubSeq(dir, 1, Len(dir) - 1),
            Tail(word))

RECURSIVE GoAll(_, _)
GoAll(dir, words) ==
    IF words = <<>> THEN dir ELSE GoAll(Go(dir, Head(words)), Tail(words))

\* `path` is `dir` or lies under it.
Under(path, dir) == Len(dir) <= Len(path) /\ SubSeq(path, 1, Len(dir)) = dir

---------------------------------------------------------------------------
(* Git.                                                                    *)
Run == GoAll(cwd, changes)
\* Without --work-tree git needs to find the repository above it.
Valid == workTree # None \/ Under(Run, Repo)
Tree == IF workTree = None THEN Repo ELSE Go(Run, workTree)
GitBase == IF Under(Run, Tree) THEN Run ELSE Tree
GitPath == Go(IF top THEN Tree ELSE GitBase, spec)
\* Otherwise git refuses. A path that leaves the tree and comes back is
\* refused too. After `:/` git takes `..` as a file name, which matches
\* nothing: an error, or for `:!` nothing excluded.
Literal == top /\ \E i \in DOMAIN spec : spec[i] = ".."
InTree ==
    IF top THEN exclude \/ ~Literal
    ELSE \A i \in 0..Len(spec) : Under(Go(GitBase, SubSeq(spec, 1, i)), Tree)

Rest == IF fromTop THEN Tree ELSE GitBase   \* what `:!x` alone starts from

GitTouches ==
    /\ Valid /\ InTree
    \* `git rm` rejects --pathspec-from-file below the top of the tree.
    /\ listed /\ verb = "rm" => GitBase = Tree
    /\ IF exclude THEN Under(Target, Rest) /\ (Literal \/ ~Under(Target, GitPath))
       ELSE IF verb = "checkout-index" THEN GitPath = Target
       ELSE Under(Target, GitPath)

\* A restore of the whole repository, which ptuf lets through on purpose.
WholeTreeRestore ==
    verb # "rm" /\ Under(Repo, IF exclude THEN Rest ELSE GitPath)

---------------------------------------------------------------------------
(* ptuf.                                                                   *)
SeenRun == IF FollowDirs THEN Run ELSE cwd
SeenTree == IF FollowDirs THEN Tree ELSE Repo
SeenBases ==
    IF ~FollowDirs \/ workTree = None THEN {SeenRun}
    ELSE IF ~OneBase THEN {SeenRun, SeenTree}
    ELSE {IF Under(SeenRun, SeenTree) THEN SeenRun ELSE SeenTree}

Matches(path) ==
    \/ path = Target
    \/ DirCoversFiles /\ Under(Target, path)
                      /\ (verb = "checkout" => ~Under(Repo, path))

\* GIT_PATH_WRITERS. `git_path_writes` drops the value of
\* --pathspec-from-file.
Reads == verb \in {"checkout", "rm"} /\ ~listed

Denies ==
    /\ Reads
    /\ IF exclude
       THEN /\ ReadExclude
            /\ \/ \E base \in SeenBases : Matches(base)
               \/ verb # "rm" /\ Matches(SeenTree)
       ELSE \E base \in SeenBases : Matches(Go(IF top THEN SeenTree ELSE base, spec))

---------------------------------------------------------------------------
NoMissedWrite == GitTouches /\ ~WholeTreeRestore => Denies
WholeTreeRestoreAllowed == Valid /\ WholeTreeRestore /\ ~exclude => ~Denies
\* `:!.claude` keeps the file, but ptuf does not subtract exclusions.
NoFalseDeny == Denies /\ Valid /\ InTree /\ ~exclude => GitTouches
=============================================================================
