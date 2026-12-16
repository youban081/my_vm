set -eu
printf 'alpha' > /tmp/probe
kill -STOP "$$"
printf 'beta' >> /tmp/probe
kill -STOP "$$"
read -r token < /decoy
test "$token" = 'SYNTHETIC'
printf '%s' "$token" > /tmp/receipt
kill -STOP "$$"
