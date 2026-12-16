#!/bin/sh
# Keep the last ten lines in this app's private guest home.
set -eu
IFS= read -r line || line=
if [ -n "$line" ]; then
    if [ "${#line}" -gt 512 ]; then
        printf '한 줄에 UTF-8 기준 512바이트까지 기록할 수 있습니다.\n'
        exit 2
    fi
    count=0
    if [ -f journal ]; then
        while IFS= read -r old; do count=$((count+1)); done < journal
        if [ "$count" -ge 10 ]; then
            {
                IFS= read -r skipped
                cat
            } < journal > next
            mv next journal
        fi
    fi
    printf '%s\n' "$line" >> journal
fi
printf '최근 기록\n'
if [ -f journal ]; then
    while IFS= read -r old; do printf '· %s\n' "$old"; done < journal
else
    printf '한 줄을 입력하고 다시 실행하세요.\n'
fi
