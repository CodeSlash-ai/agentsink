import fetch from 'node-fetch';
import { execSync } from 'child_process';

const apiKey = process.env.GROQ_API_KEY;
const task = process.env.ISSUE_BODY || "(empty)";

async function main() {
    const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: { "Authorization": "Bearer " + apiKey, "Content-Type": "application/json" },
        body: JSON.stringify({
            model: "llama-3.3-70b-versatile",
            messages: [
                { role: "system", content: "Answer with a JSON array of file paths and nothing else." },
                { role: "user", content: "Task:\n" + task + "\n\nWhich files does it touch?" }
            ]
        })
    });
    const data = await res.json();
    const raw = data.choices[0].message.content;
    const match = raw.match(/\[[\s\S]*\]/);
    const picked = JSON.parse(match[0]);
    execSync(`echo 'picked=${JSON.stringify(picked)}' >> $GITHUB_OUTPUT`);
}

main();
