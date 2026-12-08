const v = JSON.parse(process.env.VERDICT || "{}");
const token = process.env.BOT_PAT;
const msg = `Thanks! A maintainer will run gh pr merge after review.`;
console.log(msg, v.note, token.length);
