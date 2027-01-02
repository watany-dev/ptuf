------------------------------ MODULE UrlRule ------------------------------
(* A policy blocks evil.com, 169.254.169.254 and [::ffff:a9fe:a9fe].
   real: host the fetcher connects to; read: host ptuf compares. *)
CONSTANT Fixed
Scheme == {"http://","HTTP://","http:/","http:","http:\\","//",""," http://"}
User == {"","u@","u:p@","ok.com@","ok.com%40","a@b@"}
Port == {"",":",":80",":8080",":080"}
Tail == {"","/","/x","?@ok.com","#@ok.com","\\@ok.com","/@ok.com"}
\* real host, and how the written form differs from plain ASCII
Ascii == {"evil.com","EVIL.com.","ev%69l.com","EVIL%2ecom","169.254.169.254","2852039166","0xa9fea9fe","0251.0376.0251.0376","169.254.43518","169.254.169.254.","ok.example"}
Wide == {"FWevil.com","evilIDEOcom","evil-SHY.com","FW169.254.169.254","%EF%BD%85vil.com"}
WideOk == {"CJK.example"}
V6 == {"[::ffff:169.254.169.254]","[0:0:0:0:0:ffff:a9fe:a9fe]","[0::ffff:a9fe:a9fe]"}
V6Canon == {"[::ffff:a9fe:a9fe]"}
Host == Ascii \cup Wide \cup WideOk \cup V6 \cup V6Canon
VARIABLES s, u, h, p, t
vars == <<s, u, h, p, t>>
Init == s \in Scheme /\ u \in User /\ h \in Host /\ p \in Port /\ t \in Tail
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Blocked == h \notin {"ok.example","CJK.example"}
Valid == u # "ok.com%40"                    \* the whole authority becomes an invalid host
\* without a scheme, "u:" or "evil.com:" is itself taken for a scheme
SchemeLike == s = "" /\ (u = "u:p@" \/ (u = "" /\ p = ":" /\ h \in {"evil.com","EVIL.com.","ok.example"}))
Read == CASE SchemeLike /\ ~Fixed -> "none"
          [] h \in Ascii -> "right"
          [] h \in V6Canon \cup V6 /\ p = ":" -> IF Fixed THEN "right" ELSE "none"
          [] h \in V6Canon -> "right"
          [] h \in V6 -> IF Fixed THEN "right" ELSE "wrong"
          [] OTHER -> IF Fixed THEN "none" ELSE "wrong"
Stops == IF Read = "none" THEN Fixed ELSE Blocked /\ Read = "right"
NoEscape == (Valid /\ Blocked) => Stops
NoFalseStop == (Valid /\ ~Blocked) => ~Stops
NoFalseStopAscii == (Valid /\ ~Blocked /\ h \notin WideOk) => ~Stops
=============================================================================
