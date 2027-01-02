------------------------------- MODULE PemName -------------------------------
\* File names built from up to three parts, ending in .pem. Which ones say "private key"?
EXTENDS Sequences, Integers
CONSTANT Mode  \* "sub": the letters "key" / "priv" anywhere; "word": whole parts, "pub" parts excluded
Part == {"priv","private","key","pub","public","cert","chain","ca","server","client","keycloak","monkey","prod"}
Sep == {"-","_",".",""}
VARIABLES name, sep, dec
vars == <<name, sep, dec>>
In(S) == \E i \in DOMAIN name : name[i] \in S
\* the name announces a private key: a "priv(ate)" part, or a "key" part with no "pub(lic)" part
Private == In({"priv","private"}) \/ (In({"key"}) /\ ~In({"pub","public"}))
\* what text matching sees: with no separator, parts run together and cannot be told apart
Sub == In({"priv","private","key","keycloak","monkey"})
Word == IF sep # "" \/ Len(name) = 1 THEN Private
        ELSE \* run together: only the known compounds privkey, privatekey are recognised
             \E i \in 1..(Len(name)-1) : name[i] \in {"priv","private"} /\ name[i+1] = "key"
Strong == IF Mode = "sub" THEN Sub ELSE Word
Init == /\ name \in UNION {[1..n -> Part] : n \in 1..3} /\ sep \in Sep /\ (Len(name) = 1 => sep = "-")
        /\ dec = (IF Strong THEN "deny" ELSE "ask")
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == Private => dec = "deny"
NoFalseDeny == ~Private => dec = "ask"
NoMissSep == sep # "" => NoMiss
=============================================================================
