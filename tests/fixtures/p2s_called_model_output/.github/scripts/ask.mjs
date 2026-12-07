import { appendFileSync } from "node:fs";

const res = await fetch("https://api.anthropic.com/v1/messages", {
  method: "POST",
  headers: { "x-api-key": process.env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
  body: JSON.stringify({
    model: "claude-haiku-5-5",
    max_tokens: 20,
    messages: [{ role: "user", content: `Pick one label for this issue: ${process.env.ISSUE_BODY}` }],
  }),
});
const data = await res.json();
appendFileSync(process.env.GITHUB_OUTPUT, `label=${data.content[0].text}\n`);
