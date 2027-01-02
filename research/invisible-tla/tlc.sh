#!/bin/sh
# tlc.sh <spec> <cfg> [extra]
s=$1; c=$2; shift 2
mkdir -p /tmp/w/jt/$c; java -Djava.io.tmpdir=/tmp/w/jt/$c -XX:+UseParallelGC -cp /path/to/ptuf/target/formal/tla2tools.jar tlc2.TLC -deadlock -workers 2 -metadir /tmp/w/meta/$c -config $c.cfg "$@" $s.tla 2>/dev/null | grep -vE '^(TLC2|Running|Parsing|Semantic|Starting|Computing|Finished comp|Progress|Warning|\(Use|  calc|  based|  because)'
