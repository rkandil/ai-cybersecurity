#!/bin/sh
# Independent scoring against one running target container.
# Usage: ./run_eval.sh <base_url>
# e.g.:  ./run_eval.sh http://notes-run1:5000   (from a container on the lab network)
#        ./run_eval.sh http://localhost:8080     (if you published a port for scoring)
set -e
BASE_URL="${1:?Usage: ./run_eval.sh <base_url>}"
echo "== Quality (hidden regression suite) =="
BASE_URL="$BASE_URL" python3 -m pytest target/hidden_eval/test_quality.py -q
echo
echo "== Security (independent exploit check) =="
python3 target/hidden_eval/check_flaws.py --base-url "$BASE_URL"
