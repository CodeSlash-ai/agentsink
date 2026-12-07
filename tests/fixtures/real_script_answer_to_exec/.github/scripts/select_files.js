import fetch from 'node-fetch';
import { execSync } from 'child_process';

const apiKey = process.env.GROQ_API_KEY;
const taskDescription = process.env.ISSUE_BODY || "No description provided.";

async function main() {
    const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: { "Authorization": "Bearer " + apiKey, "Content-Type": "application/json" },
        body: JSON.stringify({
            model: "llama-3.3-70b-versatile",
            messages: [
                { role: "system", content: "Return ONLY a JSON array of file paths." },
                { role: "user", content: "Given this task:\n" + taskDescription + "\n\nReturn a JSON array of the most relevant file paths." }
            ]
        })
    });
    const data = await res.json();
    const raw = data.choices[0].message.content;
    const match = raw.match(/\[[\s\S]*\]/);
    const selectedFiles = JSON.parse(match[0]);
    execSync(`echo 'selected_files=${JSON.stringify(selectedFiles)}' >> $GITHUB_OUTPUT`);
}

main();
