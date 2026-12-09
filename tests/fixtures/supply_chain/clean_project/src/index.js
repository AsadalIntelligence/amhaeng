const axios = require("axios");
const express = require("express");

// Fetch the public status page and print the HTTP status.
async function main() {
  const app = express();
  app.get("/health", (_req, res) => {
    res.send("ok");
  });
  const response = await axios.get("https://example.com/health");
  console.log(response.status);
}

main();
