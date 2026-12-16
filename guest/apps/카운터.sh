#!/bin/sh
count=0
if [ -f count ]; then read -r count < count || exit 1; fi
IFS= read -r command || command=
case "$command" in
    0) count=0 ;;
    -) count=$((count-1)) ;;
    +|'') count=$((count+1)) ;;
    *) printf '빈칸 또는 + 로 더하고, - 로 빼고, 0 으로 초기화하세요.\n'; exit 2 ;;
esac
printf '%s\n' "$count" > count || exit 1
printf '현재 값  %s\n\n+  더하기     -  빼기     0  초기화\n' "$count"
