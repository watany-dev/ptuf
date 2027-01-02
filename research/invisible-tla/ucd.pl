# intervals of the Unicode properties, from perl's copy of the UCD
my %p=(DI=>qr/\p{Default_Ignorable_Code_Point}/,Bidi=>qr/\p{Bidi_Control}/,Cc=>qr/\p{Cc}/,Cf=>qr/\p{Cf}/,Zs=>qr/\p{Zs}/,Zlp=>qr/[\p{Zl}\p{Zp}]/,Mn=>qr/\p{Mn}/);
no warnings;
for my $n (sort keys %p){my($s,@r);for my $c(0..0x110000){my $m=$c<0x110000&&!($c>=0xD800&&$c<0xE000)&&chr($c)=~$p{$n};if($m&&!defined $s){$s=$c}elsif(!$m&&defined $s){push @r,"<<$s, ".($c-1).">>";undef $s}}print "$n == <<".join(", ",@r).">>\n" unless $n eq 'Mn'}
