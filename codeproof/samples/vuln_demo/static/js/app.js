const API_BASE = "http://api.vuln-demo.com/v1";
const ADMIN_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjEsInJvbGUiOiJhZG1pbiJ9.k3y9xQ";

function renderProfile(user) {
  document.getElementById("profile").innerHTML = `<div class="name">${user.name}</div>`;
}

function renderBio(user) {
  document.getElementById("bio").textContent = user.bio;
}

async function search(keyword) {
  const sql = "SELECT * FROM items WHERE name LIKE '%" + keyword + "%'";
  return db.query(sql);
}

function runShell(args) {
  const { exec } = require("child_process");
  exec("ls -l " + args, (err, stdout) => console.log(stdout));
}

function saveSession(token) {
  localStorage.setItem("access_token", token);
}

function calc(expr) {
  return eval(expr);
}

function notify(payload) {
  window.parent.postMessage(payload, "*");
}
