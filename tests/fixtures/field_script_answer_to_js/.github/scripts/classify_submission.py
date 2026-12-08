import json
import os
import re
import subprocess

ISSUE_BODY = os.environ.get('ISSUE_BODY', '')
GITHUB_OUTPUT = os.environ.get('GITHUB_OUTPUT')


def ask_model(question: str) -> str:
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    payload = {'model': 'openai/gpt-4o-mini', 'messages': [{'role': 'user', 'content': question}]}
    args = [
        'curl', '-sS', '-f',
        'https://models.github.ai/inference/chat/completions',
        '-H', 'Content-Type: application/json',
        '-H', f'Authorization: Bearer {token}',
        '--data-binary', '@-',
    ]
    proc = subprocess.run(args, input=json.dumps(payload), capture_output=True, text=True, check=False)
    resp = json.loads(proc.stdout or '{}')
    choices = resp.get('choices') or [{}]
    return (choices[0].get('message') or {}).get('content') or ''


prompt = "Give a title and a category for this submission, as JSON:\n" + ISSUE_BODY
raw = ask_model(prompt)
m = re.search(r'\{.*?\}', raw, re.S)
answer = json.loads(m.group(0)) if m else {}


def flatten(s: str) -> str:
    return re.sub(r'[\r\n]+', ' ', (s or '').strip())


outputs = {'title': flatten(answer.get('title', '')), 'category': flatten(answer.get('category', ''))}
if GITHUB_OUTPUT:
    with open(GITHUB_OUTPUT, 'a') as fh:
        for k, v in outputs.items():
            fh.write(f"{k}={v}\n")
