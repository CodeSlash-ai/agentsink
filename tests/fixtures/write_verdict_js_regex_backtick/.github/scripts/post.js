const v = JSON.parse(process.env.VERDICT || "{}");
const tok = process.env.BOT_PAT;
const { execSync } = require("child_process");
const msg = `note: ${v.note.replace(/`/g, "")} done`;
if (v.decision === "accept") execSync("gh pr merge 1", { env: { ...process.env, GH_TOKEN: tok } });
