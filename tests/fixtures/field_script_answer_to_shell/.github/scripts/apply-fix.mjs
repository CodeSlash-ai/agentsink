import { appendFileSync, writeFileSync } from "node:fs";

const API_KEY = process.env.OPENAI_API_KEY;
const URL = "https://api.openai.com/v1/chat/completions";

function output(key, value) {
  const line = String(value).replaceAll("\n", " ").trim();
  appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${line}\n`, "utf-8");
}

const title = process.env.ISSUE_TITLE || "";
const body = process.env.ISSUE_BODY || "";

const res = await fetch(URL, {
  method: "POST",
  headers: { Authorization: `Bearer ${API_KEY}`, "Content-Type": "application/json" },
  body: JSON.stringify({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: "Answer with JSON: files (path and content) and summary." },
      { role: "user", content: `Issue to fix:\n\n${title}\n\n${body}` },
    ],
  }),
});
const data = await res.json();
const parsed = JSON.parse(data?.choices?.[0]?.message?.content);
for (const f of parsed.files) {
  writeFileSync(f.path, f.content, "utf-8");
}
output("summary", parsed.summary || "fix");
output("has_changes", parsed.files.length ? "true" : "false");
