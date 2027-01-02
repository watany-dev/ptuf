#!/bin/sh
cd /tmp/ag/ws
exec env -i PATH="$PATH" HOME=/tmp/ag/home TERM=xterm GEMINI_API_KEY=dummy GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8899 AGY_CLI_DISABLE_AUTO_UPDATE=true NO_PROXY=127.0.0.1 timeout ${T:-60} /tmp/ag/bin/agy "$@"
