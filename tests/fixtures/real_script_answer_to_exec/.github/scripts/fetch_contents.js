import fs from 'fs';
const selectedFiles = JSON.parse(process.env.SELECTED_FILES);
fs.writeFileSync('/tmp/selected.txt', selectedFiles.join("\n"));
