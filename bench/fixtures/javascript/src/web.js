// Public pages and downloads.
const path = require("path");
const express = require("express");

const app = express();
const FILES = path.join(__dirname, "files");

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

app.get("/greet", function greet(req, res) {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/greet-safe", function greetSafe(req, res) {
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/continue", function continueTo(req, res) {
  res.redirect(req.query.next);
});

app.get("/download/:name", function download(req, res) {
  res.sendFile(path.join(FILES, req.params.name));
});

app.get("/download-safe/:name", function downloadSafe(req, res) {
  res.sendFile(req.params.name, { root: FILES });
});

module.exports = app;
