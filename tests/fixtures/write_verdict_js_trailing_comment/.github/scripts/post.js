const v = JSON.parse(process.env.VERDICT || "{}");
const token = process.env.BOT_PAT;
const label = v.decision; // never "APPROVE" here, only labels
console.log(label, token.length);
