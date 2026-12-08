const v = JSON.parse(process.env.VERDICT || "{}");
const token = process.env.BOT_PAT;
/*
  Maintainers then run: gh pr merge --squash
  and git push the release branch.
*/
console.log(v.note, token.length);
