------------------------------ MODULE RmParent ------------------------------
(***************************************************************************)
(* Where `a/../b` leads when `a` may be a link.  The kernel follows the    *)
(* link first, so `..` is the parent of its target.  ptuf (`fold_parents`  *)
(* in src/rules/destructive_rm.rs) resolves `..` as text, and only if the  *)
(* directory it leaves is no link.                                         *)
(*                                                                         *)
(* One state is a path and the links on the disk.  The same comparison     *)
(* runs against a real directory in `folds_parents_like_the_kernel`.       *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS Names, MaxLen, ChecksLinks

VARIABLES path, links
vars == <<path, links>>

Front(s) == SubSeq(s, 1, Len(s) - 1)
None == <<"none">>
Dirs == {<<>>} \cup {<<a>> : a \in Names} \cup {<<a, b>> : a, b \in Names}

Init == /\ path = <<>>
        \* At most two links; each leads to a real directory.
        /\ links \in {l \in [Dirs \ {<<>>} -> Dirs \cup {None}] :
             /\ \A d \in DOMAIN l : l[d] # None =>
                  /\ l[d] \in Dirs
                  /\ \A i \in 1..Len(l[d]) : l[SubSeq(l[d], 1, i)] = None
             /\ \A d \in DOMAIN l : Len(d) = 2 /\ l[d] # None => l[Front(d)] = None}
Next == /\ Len(path) < MaxLen
        /\ \E s \in Names \cup {".."} : path' = Append(path, s)
        /\ UNCHANGED links
Spec == Init /\ [][Next]_vars

IsLink(d) == d \in DOMAIN links /\ links[d] # None

RECURSIVE Kernel(_, _)
Kernel(at, rest) ==
  IF rest = <<>> THEN at
  ELSE LET next == Append(at, Head(rest)) IN
       CASE Head(rest) = ".." -> Kernel(IF at = <<>> THEN at ELSE Front(at), Tail(rest))
         [] IsLink(next) -> Kernel(links[next], Tail(rest))
         [] OTHER -> Kernel(next, Tail(rest))

\* A link seen through another one: what `is_symlink` answers.
LinkAt(text) == text # <<>> /\ IsLink(Append(Kernel(<<>>, Front(text)), text[Len(text)]))

RECURSIVE Fold(_, _)
Fold(kept, rest) ==
  IF rest = <<>> THEN <<"folded", kept>>
  ELSE CASE Head(rest) # ".." -> Fold(Append(kept, Head(rest)), Tail(rest))
         [] kept = <<>> \/ (ChecksLinks /\ LinkAt(kept)) -> <<"kept">>
         [] OTHER -> Fold(Front(kept), Tail(rest))

\* A path that is folded names the same file as before.
SamePlace ==
  LET text == Fold(<<>>, path) IN
  text[1] = "folded" => Kernel(<<>>, text[2]) = Kernel(<<>>, path)
=============================================================================
