const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

function writeTmp(name, text) {
  const file = path.join(os.tmpdir(), name);
  fs.writeFileSync(file, text);
  return file;
}

function renderTemplate(text) {
  return '### Review\n\n' + text;
}

async function main() {
  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.OPENROUTER_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'openai/gpt-4o-mini',
      messages: [{ role: 'user', content: 'Review this issue:\n' + process.env.ISSUE_BODY }],
    }),
  });
  const data = await res.json();
  const answer = data.choices[0].message.content;
  const commentFile = writeTmp("comment.md", String(answer).slice(0, 65000));
  cp.execSync(`gh issue comment ${process.env.ISSUE_NUMBER} --body-file "${commentFile}"`, { stdio: "inherit" });
}

main();
