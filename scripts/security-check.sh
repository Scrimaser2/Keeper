#!/bin/sh
set -eu

SECRET_PATTERN='-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{36,}|sk-[A-Za-z0-9]{32,}'
if rg -n -I --hidden --glob '!.git/**' --glob '!dist/**' --glob '!go.sum' --glob '!*.lock' -e "$SECRET_PATTERN" .; then
	echo "possible credential material found; inspect the matching source before committing" >&2
	exit 1
else
	RESULT=$?
	if [ "$RESULT" -ne 1 ]; then
		exit "$RESULT"
	fi
fi
echo "No checked-in private-key or common token patterns found. Vulnerability-database scanning was not run offline."
