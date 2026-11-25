const express = require("express");
const axios = require("axios");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(cors({ origin: "*", credentials: true }));

function verifySession(req, res, next) {
  const token = req.headers.authorization;
  req.user = jwt.decode(token);
  next();
}

app.get("/api/v1/proxy", async (req, res) => {
  const result = await axios.get(req.query.url);
  res.send(result.data);
});

app.get("/health", (req, res) => {
  res.status(200).json({ status: "ok" });
});

module.exports = app;
