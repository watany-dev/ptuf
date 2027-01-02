------------------------------ MODULE UrlHost ------------------------------
(* Spellings of two addresses a policy blocks; node's WHATWG URL is the oracle. *)
Scheme == {"http://","HTTP://","http:/","http:","http:\\","//",""," http://"}
User == {"","u@","u:p@","ok.com@","ok.com%40","a@b@"}
Host == {"evil.com","EVIL.com.","evil.com..","ev%69l.com","EVIL%2ecom","FWevil.com","evilIDEOcom","evil-SHY.com","xn--evil","169.254.169.254","2852039166","0xa9fea9fe","0251.0376.0251.0376","169.254.43518","169.254.169.254.","FW169.254.169.254","[::ffff:169.254.169.254]","[::ffff:a9fe:a9fe]","[0:0:0:0:0:ffff:a9fe:a9fe]","[0::ffff:a9fe:a9fe]"}
Port == {"",":",":80",":8080",":080"}
Tail == {"","/","/x","?@ok.com","#@ok.com","\\@ok.com","/@ok.com"}
VARIABLES s, u, h, p, t
vars == <<s, u, h, p, t>>
Init == s \in Scheme /\ u \in User /\ h \in Host /\ p \in Port /\ t \in Tail
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
=============================================================================
