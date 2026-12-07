import { appendFileSync, writeFileSync } from "node:fs";

const API_KEY = process.env.BIGMODEL_API_KEY;
const GLM_URL = process.env.BIGMODEL_BASE_URL || "https://open.bigmodel.cn/api/paas/v4/chat/completions";

function setOutput(key, value) {
  const safeVal = String(value).replaceAll("\n", " ").trim();
  appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${safeVal}\n`, "utf-8");
}

const title = process.env.ISSUE_TITLE || "";
const body = process.env.ISSUE_BODY || "";

const res = await fetch(GLM_URL, {
  method: "POST",
  headers: { Authorization: `Bearer ${API_KEY}`, "Content-Type": "application/json" },
  body: JSON.stringify({
    model: "glm-4-plus",
    messages: [
      { role: "system", content: "Return ONLY valid JSON with keys 'files' and 'summary'." },
      { role: "user", content: `Fix this issue.\n\n${title}\n\n${body}` },
    ],
  }),
});
const data = await res.json();
const parsed = JSON.parse(data?.choices?.[0]?.message?.content);
for (const f of parsed.files) {
  writeFileSync(f.path, f.content, "utf-8");
}
setOutput("summary", parsed.summary || "automated fix");
setOutput("has_changes", parsed.files.length ? "true" : "false");
