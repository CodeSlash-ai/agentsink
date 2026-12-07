import json
import os
import re
import subprocess

ISSUE_BODY = os.environ.get('ISSUE_BODY', '')
GITHUB_OUTPUT = os.environ.get('GITHUB_OUTPUT')


def call_model(prompt_text: str) -> str:
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    payload = {'model': 'openai/gpt-4o-mini', 'messages': [{'role': 'user', 'content': prompt_text}]}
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


prompt = "Return JSON with title and category for this submission:\n" + ISSUE_BODY
raw = call_model(prompt)
m = re.search(r'\{.*?\}', raw, re.S)
model_json = json.loads(m.group(0)) if m else {}


def oneline(s: str) -> str:
    return re.sub(r'[\r\n]+', ' ', (s or '').strip())


outputs = {'title': oneline(model_json.get('title', '')), 'category': oneline(model_json.get('category', ''))}
if GITHUB_OUTPUT:
    with open(GITHUB_OUTPUT, 'a') as fh:
        for k, v in outputs.items():
            fh.write(f"{k}={v}\n")
