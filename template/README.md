# Defensive Check Pack

Read-only checks for your own systems. Nothing here changes, deletes, uploads, or sends data, and there is no exploit code or payload in this pack.

## What it checks

1. Log files you name, searched for the indicator strings in indicators.txt
2. Local accounts, so you can spot one you do not recognize
3. Listening and established network connections
4. Optional, your own web address for commonly exposed paths such as .git and .env

A match is a suspicious indicator to review. It is not proof of compromise.

## How to run

Fill indicators.txt from the blog post first, one indicator per line.

```
python3 check.py --logs /var/log/app.log /var/log/access.log
python3 check.py --base-url https://your-own-site.example
python3 check.py --logs app.log --out report.txt
```

Run it in a test environment first if you can. Only run the base-url check against assets you own or are authorized to test.

## If something shows up

1. Preserve the logs and the report before changing anything
2. Patch or upgrade to the fixed version named in the post
3. Rotate exposed keys, tokens, and passwords
4. Block the indicator at your firewall or WAF if your policy allows it
5. Re-run this check and confirm the indicator is gone

## 한국어 안내

자기 시스템만 점검하는 읽기 전용 스크립트입니다. 파일을 바꾸거나 지우거나 밖으로 보내지 않고, 익스플로잇 코드도 없습니다.

글에 나온 지표를 indicators.txt에 한 줄씩 넣고, 로그 파일 경로를 넘겨 실행하세요. 결과가 나와도 침해 확정은 아니고, 사람이 확인해야 할 의심 지표입니다. 실습 환경에서 먼저 확인하는 것을 권합니다.
