const v = JSON.parse(process.env.VERDICT || "{}");
const tok = process.env.BOT_PAT;
const { execSync } = require("child_process");
function sh(cmd) {
  // log, then run
  console.log(`$ ${cmd}`);
  const opts = { stdio: "inherit" };
  const env = { ...process.env, GH_TOKEN: tok };
  opts.env = env;
  const t = 300000;
  opts.timeout = t;
  return execSync(cmd, opts);
}
if (v.decision === "accept") sh(`gh pr merge ${v.n} --squash`);
