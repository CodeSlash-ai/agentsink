import fs from 'fs';
const picked = JSON.parse(process.env.PICKED_FILES);
fs.writeFileSync('/tmp/picked.txt', picked.join("\n"));
