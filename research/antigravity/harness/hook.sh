#!/bin/sh
in=$(cat)
{ echo "--- cwd=$(pwd)"; printf "%s\n" "$in"; env | sed 's/=.*//' | sort | tr '\n' ' '; echo; } >> /tmp/ag/hook.log
cat /tmp/ag/reply
