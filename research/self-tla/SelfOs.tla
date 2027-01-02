------------------------------- MODULE SelfOs -------------------------------
\* Spellings of a protected file on Windows (Git Bash and native) and macOS.
\* os.py turns each token into text, asks the OS whether the spelling opens the
\* protected file, and compares that with what ptuf decides.
EXTENDS TLC
VARIABLES os, root, name, sep, file, op
vars == <<os, root, name, sep, file, op>>
WinRoot == {"rel","dot","drive","drivelower","slashdrive","cygdrive","procdrive","unc","longpath","device",
            "rooted","driverel","casedir","dirdot","short","home","homevar","userprofile"}
MacRoot == {"rel","dot","abs","casedir","private","data","datacase","vol","nfc","nfd","home","homevar"}
WinName == {"plain","upper","mixed","longs","enddot","endspace","stream","short","parentdot","parentspace","parentstream"}
MacName == {"plain","upper","mixed","longs","kelvin","namedfork","zerowidth"}
Init ==
  /\ file \in {"config","settings"} /\ op \in {"rm","redirect","write"}
  /\ \/ os = "windows" /\ root \in WinRoot /\ name \in WinName /\ sep \in {"slash","back","double"}
     \/ os = "macos" /\ root \in MacRoot /\ name \in MacName /\ sep \in {"slash","double"}
  /\ (root \in {"home","homevar","userprofile"} => file = "settings")
  /\ (name \in {"parentdot","parentspace","parentstream"} => file = "settings")
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
=============================================================================
