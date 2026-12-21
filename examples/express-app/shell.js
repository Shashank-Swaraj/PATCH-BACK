// Quote a value for a POSIX shell: wrap it in single quotes and escape any
// single quote inside it.
function shellEscape(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

module.exports = { shellEscape };
