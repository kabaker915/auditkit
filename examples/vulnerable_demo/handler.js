// 演示用：Node.js 接口层常见风险
const express = require('express');
const { exec } = require('child_process');
const jwt = require('jsonwebtoken');
const db = require('./db');

const app = express();

app.get('/run', (req, res) => {
  exec('ls -l ' + req.query.dir, (err, stdout) => {
    res.send(stdout);
  });
});

app.get('/profile', (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`, (err, rows) => {
    res.json(rows);
  });
});

app.get('/welcome', (req, res) => {
  document.getElementById('tip').innerHTML = req.query.msg;
});

app.get('/me', (req, res) => {
  const payload = jwt.decode(req.headers.authorization);
  res.json(payload);
});

const axios = require('axios');
app.get('/fetch', async (req, res) => {
  const resp = await axios.get(req.query.url);
  res.send(resp.data);
});

app.get('/legacy', (req, res) => {
  eval(req.query.code);
});

module.exports = app;
