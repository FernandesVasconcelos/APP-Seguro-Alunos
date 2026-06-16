import express from "express";
import session from "express-session";
import { readFileSync, writeFileSync } from "fs";
import bcrypt from "bcrypt";
import validator from "validator";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({ secret: "AppSecretDoSenac2026.123456", resave: false, saveUninitialized: false,
  cookie: { maxAge: 60*60*1000, httpOnly: true, secure: false } }));

app.set("view engine", "ejs");
app.set("views", "./src/views");
app.use(express.static("public"));

function carregarUsers() { try{return JSON.parse(readFileSync("dados/usuarios.json","utf-8"));}catch{return [];} }
function salvarUsers(u:any[]) { writeFileSync("dados/usuarios.json", JSON.stringify(u,null,2)); }
function carregarComentarios() { try{return JSON.parse(readFileSync("dados/comentarios.json","utf-8"));}catch{return [];} }
function salvarComentarios(c:any[]) { writeFileSync("dados/comentarios.json", JSON.stringify(c,null,2)); }

const saltRounds = 10;

// LOGIN
app.get("/login", (req,res) => { const flash=req.session.flash||null; req.session.flash=null; res.render("login",{flash}); });
app.post("/login", (req,res) => {
  const {email,senha} = req.body;
  const users = carregarUsers();
  const senhaHash = bcrypt.hash(senha, saltRounds)
  const user = users.find((u:any) => u.email === email && u.senha === senhaHash);
  if (!user) { req.session.flash = "Email ou senha incorretos.";
  res.redirect("/login"); return; }
  req.session.userId = user.id; req.session.userName = user.nome; req.session.userRole = user.role;
  res.redirect("/");
});

// REGISTRO
app.get("/registro", (req,res) => { res.render("registro",{flash:null}); });
app.post("/registro", (req,res) => {
  const {nome,email,senha} = req.body;
  const senhaHash = bcrypt.hash(senha, saltRounds);
  if (validator.isEmail(email) || validator.normalizeEmail(email)) { 
    req.session.flash = "Email inválido!";
    res.redirect("/registro"); return; }
  const users = carregarUsers();
  users.push({ id: users.length+1, nome, email, senhaHash, role: "user" });
  salvarUsers(users);
  req.session.flash = "Conta criada!"; res.redirect("/login");
});

app.get("/logout", (req,res) => { req.session.destroy(()=>res.redirect("/login")); });

// HOME + COMENTÁRIOS
app.get("/", (req,res) => {
  if (!req.session.userId) { res.redirect("/login"); return; }
  const comentarios = carregarComentarios();
  const flash = req.session.flash||null; req.session.flash=null;
  res.render("home", { nome:req.session.userName, role:req.session.userRole, comentarios, flash });
});

app.post("/comentar", (req,res) => {
  if (!req.session.userId) { res.redirect("/login"); return; }
  const coments = carregarComentarios();
  const textoSanitizado = validator.escape(req.body.texto);
  if (coments.length >= 100 || !req.body.texto.trim) { req.session.flash = "Erro ao comentar."; res.redirect("/"); return; }
  coments.push({ id: coments.length+1, userId: req.session.userId, autor: req.session.userName,
    texto: textoSanitizado, data: new Date().toLocaleDateString("pt-BR") });
  salvarComentarios(coments);
  res.redirect("/");
});

// EDITAR COMENTÁRIO
app.post("/comentarios/:id/editar", (req,res) => {
  if (!req.session.userId) { res.redirect("/login"); return; }
  const coments = carregarComentarios();
  const c = coments.find((c:any) => c.id === Number(req.params.id));
  if (req.session.userRole !== "admin" && c.userId !== req.session.userId) { req.session.flash = "Não autorizado."; res.redirect("/"); return; }
  if (c) { c.texto = req.body.texto; salvarComentarios(coments); }
  res.redirect("/");
});

// REMOVER COMENTÁRIO
app.post("/comentarios/:id/remover", (req,res) => {
  if (!req.session.userId) { res.redirect("/login"); return; }
  let coments = carregarComentarios();
  if (req.session.userRole !== "admin") { req.session.flash = "Não autorizado."; res.redirect("/"); return; }
  coments = coments.filter((c:any) => c.id !== Number(req.params.id));
  salvarComentarios(coments);
  res.redirect("/");
});

// API USUÁRIOS
app.get("/api/usuarios", (req,res) => {
  const users = carregarUsers();
  const usersSalvos = users.map((u:any) => ({ id:u.id, nome:u.nome, email:u.email, role:u.role }));
  res.json(usersSalvos);
});

// ADMIN (sem guard!)
app.get("/admin", (req,res) => {
  // ⚠️ VULNERABILIDADE 11: sem requireRole! Qualquer logado acessa!
  if (!req.session.userId) { res.redirect("/login"); return; }
  res.render("admin", { usuarios: carregarUsers(), flash:null });
});

app.listen(3000, () => console.log("⚠️  App VULNERÁVEL rodando (NÃO usar em produção!)"));
