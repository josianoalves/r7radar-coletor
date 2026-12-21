#!/usr/bin/env node
// Coletor do Duzi Monitoramento (a "antena" instalada em cada provedor; antes R7 Radar).
// Roda na rede do provedor (Linux, como serviço), pinga e lê SNMP dos equipamentos que o painel mandar
// e envia os resultados para o painel por HTTPS. Só faz conexões de saída: não abre porta nenhuma.
// Configuração: /etc/r7radar-coletor.json { "url": "https://...", "token": "..." } (criado pelo instalar.sh).
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const crypto = require('crypto');
// O Node 22 (OpenSSL 3.5) abre o HTTPS com uma chave pós-quântica (X25519MLKEM768): o primeiro pacote do TLS passa de
// 1.500 bytes e se perde em redes com MTU menor ou sem ajuste de MSS (PPPoE, túneis), e a conexão trava (PlayNet, 2026-12-20).
// Com as curvas clássicas o pacote fica pequeno, como o do curl, e passa em qualquer rede.
require('tls').DEFAULT_ECDH_CURVE = 'X25519:prime256v1:secp384r1';

// atualização automática: a versão nova baixada do painel fica em <estado>/codigo (a pasta /opt é só leitura para o serviço).
// Se existir lá uma versão válida E ASSINADA (chave do Duzi Monitoramento abaixo), ela é que roda.
const VERSAO = '1.6.1';
// chave pública Ed25519 do Duzi Monitoramento: só código assinado com a chave privada (que fica fora do painel) é aceito
const CHAVE_PUBLICA = 'MCowBQYDK2VwAyEAKBP62O1SaPo0446PZBUnyTRr7c72HzOaj8UcjXYPKmI=';
function confereAssinatura(dir) {
  const ler = (a) => fs.readFileSync(path.join(dir, a), 'utf8');
  const sha = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex');
  const a = JSON.parse(ler('assinatura.json')), col = ler('coletor.js'), snm = ler('snmp.js');
  if (sha(col) !== a.coletor || sha(snm) !== a.snmp) throw new Error('arquivo diferente do assinado');
  if (!col.includes("const VERSAO = '" + a.versao + "'")) throw new Error('versão diferente da assinada');
  const manifesto = 'duzi-coletor\n' + a.versao + '\n' + a.coletor + '\n' + a.snmp + '\n';
  const chave = crypto.createPublicKey({ key: Buffer.from(CHAVE_PUBLICA, 'base64'), format: 'der', type: 'spki' });
  if (!crypto.verify(null, Buffer.from(manifesto, 'utf8'), chave, Buffer.from(String(a.assinatura || ''), 'base64'))) throw new Error('assinatura inválida');
  return a.versao;
}
const versaoMaior = (a, b) => { const x = String(a).split('.').map(Number), y = String(b).split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };
const ESTADO_INI = process.env.STATE_DIRECTORY || path.join(__dirname, 'estado');
const CODIGO_NOVO = path.join(ESTADO_INI, 'codigo', 'coletor.js');
const versaoBaixada = () => { try { return (fs.readFileSync(CODIGO_NOVO, 'utf8').match(/const VERSAO = '([\d.]+)'/) || [])[1]; } catch { return null; } };
if (!process.env.R7_CODIGO_NOVO && __filename !== CODIGO_NOVO && versaoMaior(versaoBaixada(), VERSAO)) {
  let ok = false;
  try { confereAssinatura(path.dirname(CODIGO_NOVO)); ok = true; }
  catch (e) { console.log(new Date().toISOString(), 'Versão baixada recusada (' + e.message + '); apagando e usando a instalada.'); try { fs.rmSync(path.dirname(CODIGO_NOVO), { recursive: true, force: true }); } catch {} }
  if (ok) {
    process.env.R7_CODIGO_NOVO = '1';
    try { require(CODIGO_NOVO); return; } catch (e) { console.log(new Date().toISOString(), 'ERRO ao carregar a versão atualizada, usando a instalada:', e.message); }
  }
}
const snmp = require('./snmp');

const CONF = JSON.parse(fs.readFileSync(process.env.COLETOR_CONF || '/etc/r7radar-coletor.json', 'utf8'));
const URL_PAINEL = String(CONF.url || '').replace(/\/+$/, '');
const CAB = {
  Authorization: 'Bearer ' + CONF.token, 'Content-Type': 'application/json',
  'X-Coletor-Host': os.hostname(), 'X-Coletor-Versao': VERSAO, 'X-Coletor-Sistema': `${os.platform()} ${os.release()}`,
};
const log = (...a) => console.log(new Date().toISOString(), ...a);
const espera = (ms) => new Promise((ok) => setTimeout(ok, ms));
// pasta de estado (systemd StateDirectory=r7radar-coletor -> /var/lib/r7radar-coletor): fila guardada e última configuração
const ESTADO = process.env.STATE_DIRECTORY || path.join(__dirname, 'estado');
const PASTA_FILA = path.join(ESTADO, 'fila');
fs.mkdirSync(PASTA_FILA, { recursive: true });
const DIAS_GUARDAR = 7;            // se o painel ficar fora, guarda até 7 dias de leituras
const MAX_DISCO = 300 * 1048576;   // e no máximo 300 MB

async function api(metodo, caminho, corpo, timeout = 20e3) {
  const r = await fetch(URL_PAINEL + caminho, { method: metodo, headers: CAB, body: corpo ? JSON.stringify(corpo) : undefined, signal: AbortSignal.timeout(timeout) });
  if (r.status === 401) throw Object.assign(new Error('token recusado pelo painel (coletor revogado ou token errado)'), { token: true });
  if (!r.ok) throw new Error('painel respondeu ' + r.status);
  return r.json();
}

// ---------- ping (sem shell; só IPv4 ou nome simples) ----------
const WIN = process.platform === 'win32';
const alvoValido = (ip) => /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || /^[a-z0-9][a-z0-9.-]{0,200}$/i.test(ip);
function pingar(ip) {
  return new Promise((ok) => {
    if (!alvoValido(ip)) return ok({ ok: false, erro: 'IP inválido' });
    const args = WIN ? ['-n', '1', '-w', '1500', ip] : ['-c', '1', '-W', '2', ip];
    const ini = Date.now();
    execFile('ping', args, { timeout: 5000, windowsHide: true }, (err, out) => {
      out = String(out || '');
      const vivo = /ttl=/i.test(out) && (WIN || !err);
      const m = out.match(/(?:time|tempo)[=<]\s*([\d.,]+)\s*ms/i), t = out.match(/ttl=(\d+)/i);
      ok({ ok: vivo, ms: vivo ? (m ? Math.round(parseFloat(m[1].replace(',', '.'))) : Date.now() - ini) : null, ttl: vivo && t ? Number(t[1]) : null });
    });
  });
}
// rajada de n pings (sites externos): mede perda, média, pico e jitter numa rodada só
function pingarVarios(ip, n = 5) {
  return new Promise((ok) => {
    if (!alvoValido(ip)) return ok({ ok: false, erro: 'IP inválido' });
    const args = WIN ? ['-n', String(n), '-w', '1000', ip] : ['-c', String(n), '-i', '0.2', '-W', '1', ip];
    execFile('ping', args, { timeout: n * 1500 + 4000, windowsHide: true }, (err, out) => {
      const t = String(out || '').split(/\r?\n/).filter((l) => /ttl=/i.test(l)).map((l) => { const m = l.match(/(?:time|tempo)[=<]\s*([\d.,]+)\s*ms/i); return m ? parseFloat(m[1].replace(',', '.')) : null; }).filter((x) => x != null);
      const rec = Math.min(n, t.length), r1 = (x) => Math.round(x * 10) / 10;
      const jit = t.length > 1 ? t.slice(1).reduce((s, x, i) => s + Math.abs(x - t[i]), 0) / (t.length - 1) : null;
      ok({ ok: rec > 0, ms: rec ? Math.round(t.reduce((s, x) => s + x, 0) / t.length) : null, max: rec ? Math.round(Math.max(...t)) : null, enviados: n, recebidos: rec, jitter: jit == null ? null : r1(jit) });
    });
  });
}async function emParalelo(lista, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, lista.length) }, async () => { while (i < lista.length) { const a = lista[i++]; await fn(a); } }));
}

// ---------- estado ----------
let alvos = [], intervalo = 30, intervaloSnmp = 60;
const fila = []; // resultados ainda não entregues (em memória)
const LOTE = 300;   // leituras por envio
const SOBRA = 4;    // com mais que isso na memória sem conseguir enviar (~2 min), desce para o disco
const erros = {}; // último erro de cada parte (config, envio, comandos): só registra quando muda
const falhou = (onde, e) => { if (erros[onde] !== e.message) log('ERRO', `${onde}: ${e.message}`); erros[onde] = e.message; };
const voltou = () => { if (Object.keys(erros).length) log('ok: comunicação com o painel normalizada'); for (const k in erros) delete erros[k]; };

// ---------- fila em disco (painel fora do ar) ----------
// Arquivos por hora: fila/AAAAMMDDHH.jsonl, uma leitura por linha. Os mais antigos são enviados primeiro.
const segmentos = () => fs.readdirSync(PASTA_FILA).filter((a) => a.endsWith('.jsonl')).sort();
function paraDisco() {
  if (!fila.length) return;
  const porHora = {};
  for (const it of fila) { const h = (it.quando || new Date().toISOString()).slice(0, 13).replace(/\D/g, ''); (porHora[h] = porHora[h] || []).push(JSON.stringify(it)); }
  for (const [h, linhas] of Object.entries(porHora)) fs.appendFileSync(path.join(PASTA_FILA, h + '.jsonl'), linhas.join('\n') + '\n');
  log(`painel fora do ar: ${fila.length} leituras guardadas em disco (${segmentos().length} arquivo(s))`);
  fila.length = 0;
  limparDisco();
}
function limparDisco() {
  const corte = new Date(Date.now() - DIAS_GUARDAR * 864e5).toISOString().slice(0, 13).replace(/\D/g, '');
  let segs = segmentos();
  for (const s of segs) if (s.slice(0, 10) < corte) fs.unlinkSync(path.join(PASTA_FILA, s));
  segs = segmentos();
  let total = segs.reduce((n, s) => n + fs.statSync(path.join(PASTA_FILA, s)).size, 0);
  while (total > MAX_DISCO && segs.length) { const s = segs.shift(); total -= fs.statSync(path.join(PASTA_FILA, s)).size; fs.unlinkSync(path.join(PASTA_FILA, s)); }
}
// manda o que está guardado em disco (do mais antigo para o mais novo); para no primeiro erro
async function enviarDisco() {
  for (const s of segmentos()) {
    const arq = path.join(PASTA_FILA, s);
    let linhas = fs.readFileSync(arq, 'utf8').split('\n').filter(Boolean);
    while (linhas.length) {
      const lote = linhas.slice(0, LOTE).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      await api('POST', '/api/coletor/dados', { lote }, 60e3);
      linhas = linhas.slice(LOTE);
      if (linhas.length) fs.writeFileSync(arq, linhas.join('\n') + '\n'); else fs.unlinkSync(arq);
    }
    log(`histórico guardado enviado: ${s}`);
  }
}

// configuração: guarda a última recebida para continuar coletando mesmo se o painel estiver fora quando o coletor reiniciar
const ARQ_CONFIG = path.join(ESTADO, 'config.json');
function usarConfig(c) {
  const antes = alvos.length; alvos = Array.isArray(c.alvos) ? c.alvos.filter((a) => alvoValido(String(a.ip))) : [];
  intervalo = Math.max(10, Number(c.intervalo) || 30); intervaloSnmp = Math.max(30, Number(c.intervaloSnmp) || 60);
  if (antes !== alvos.length) log(`monitorando ${alvos.length} equipamento(s), ${alvos.filter((a) => a.snmp).length} com SNMP`);
}
try { usarConfig(JSON.parse(fs.readFileSync(ARQ_CONFIG, 'utf8'))); log('usando a última configuração guardada até falar com o painel'); } catch {}

async function buscarConfig() {
  try {
    const c = await api('GET', '/api/coletor/config');
    try { fs.writeFileSync(ARQ_CONFIG, JSON.stringify(c), { mode: 0o600 }); } catch {}
    usarConfig(c);
    if (c.versaoAtual && maisNova(c.versaoAtual, VERSAO)) atualizar(c.versaoAtual);
    voltou();
  } catch (e) { falhou('config', e); }
}
// ---------- atualização automática ----------
const maisNova = versaoMaior;
const tentadas = new Set();
async function atualizar(versao) {
  if (tentadas.has(versao)) return; tentadas.add(versao);
  const dir = path.join(ESTADO, 'codigo'), tmp = path.join(ESTADO, 'codigo-novo');
  try {
    log(`atualizando o coletor: ${VERSAO} -> ${versao}`);
    fs.rmSync(tmp, { recursive: true, force: true }); fs.mkdirSync(tmp, { recursive: true });
    for (const arq of ['coletor.js', 'snmp.js', 'assinatura.json']) {
      const r = await fetch(URL_PAINEL + '/coletor/' + arq, { signal: AbortSignal.timeout(30e3) });
      if (!r.ok) throw new Error(arq + ': painel respondeu ' + r.status);
      fs.writeFileSync(path.join(tmp, arq), await r.text());
    }
    // só troca por código assinado pelo Duzi Monitoramento e da versão esperada
    if (confereAssinatura(tmp) !== versao) throw new Error('versão assinada não confere');
    // confere a sintaxe antes de trocar (não troca por um arquivo quebrado)
    for (const arq of ['coletor.js', 'snmp.js']) await new Promise((ok, erro) => execFile(process.execPath, ['--check', path.join(tmp, arq)], { timeout: 20e3 }, (e, so, se) => (e ? erro(new Error(arq + ' com erro: ' + String(se).slice(0, 200))) : ok())));
    fs.rmSync(dir, { recursive: true, force: true }); fs.renameSync(tmp, dir);
    log('atualizado; reiniciando para usar a versão ' + versao);
    setTimeout(() => process.exit(0), 1000); // o systemd sobe de novo (Restart=always)
  } catch (e) { log('ERRO na atualização automática:', e.message); fs.rmSync(tmp, { recursive: true, force: true }); }
}
async function enviar() {
  try {
    if (segmentos().length) await enviarDisco(); // primeiro o que ficou guardado, na ordem
    while (fila.length) { const lote = fila.slice(0, LOTE); await api('POST', '/api/coletor/dados', { lote }, 30e3); fila.splice(0, lote.length); }
    voltou();
  } catch (e) {
    falhou('envio', e);
    if (fila.length > SOBRA) paraDisco();
  }
}
const guardar = (item) => fila.push(item);
// tráfego de cada porta calculado aqui (diferença dos contadores entre duas leituras), para o histórico não depender da ordem de chegada
const anterior = {};
function calcularTrafego(eq, r) {
  const ant = anterior[eq] || {};
  for (const [porta, p] of Object.entries((r && r.portas) || {})) {
    const a = ant[porta];
    if (a && a.inOct != null && p.inOct != null && p.t > a.t) {
      const dt = (p.t - a.t) / 1000;
      p.rxBps = p.inOct >= a.inOct ? Math.round(((p.inOct - a.inOct) * 8) / dt) : null;
      p.txBps = p.outOct >= a.outOct ? Math.round(((p.outOct - a.outOct) * 8) / dt) : null;
    }
  }
  if (r && r.portas) anterior[eq] = r.portas;
}

async function cicloPing() {
  for (;;) {
    const ini = Date.now();
    await buscarConfig();
    if (alvos.length) {
      const ping = {};
      await emParalelo(alvos, 16, async (a) => {
        const n = Math.min(10, Number(a.rajada) || 1);
        const r = n > 1 ? await pingarVarios(a.ip, n) : await pingar(a.ip);
        ping[a.eq] = n > 1 ? { ip: a.ip, ok: r.ok, ms: r.ms, enviados: r.enviados, recebidos: r.recebidos, max: r.max, jitter: r.jitter } : { ip: a.ip, ok: r.ok, ms: r.ms };
      });
      guardar({ quando: new Date(ini).toISOString(), ping });
    }
    await enviar();
    await espera(Math.max(1000, intervalo * 1000 - (Date.now() - ini)));
  }
}
// valores extras que o painel pede para cada equipamento (OIDs próprios da marca): get de OIDs soltos e walk de tabelas pequenas
const oidOk = (o) => /^1(\.\d+){3,40}$/.test(String(o));
async function lerExtras(a, r) {
  const ex = a.extras; if (!ex || !r) return;
  const out = {};
  try {
    const gets = (ex.get || []).filter(oidOk).slice(0, 40);
    if (gets.length) Object.assign(out, await snmp.get(a.ip, a.comunidade, gets));
    for (const base of (ex.walk || []).filter(oidOk).slice(0, 10)) for (const v of await snmp.walk(a.ip, a.comunidade, base, 600)) out[v.oid] = v.valor;
  } catch (e) { out.erro = e.message; }
  r.extras = out;
}
async function cicloSnmp() {
  await espera(8000);
  for (;;) {
    const ini = Date.now();
    const lista = alvos.filter((a) => a.snmp && a.comunidade);
    if (lista.length) {
      const out = {};
      await emParalelo(lista, 8, async (a) => {
        try { out[a.eq] = await snmp.lerEquipamento(a.ip, a.comunidade, a.portas || []); calcularTrafego(a.eq, out[a.eq]); await lerExtras(a, out[a.eq]); } catch (e) { out[a.eq] = { erro: e.message }; }
      });
      guardar({ quando: new Date().toISOString(), snmp: out });
    }
    await espera(Math.max(1000, intervaloSnmp * 1000 - (Date.now() - ini)));
  }
}
// pedidos feitos na tela do painel ("Testar ping", "Testar SNMP"): espera longa, responde na hora
async function cicloComandos() {
  for (;;) {
    let cmds;
    try { cmds = await api('GET', '/api/coletor/comandos', null, 40e3); }
    catch (e) { falhou('comandos', e); await espera(e.token ? 60e3 : 5000); continue; }
    for (const c of cmds || []) {
      (async () => {
        let resultado = null, erro = null;
        try {
          if (c.tipo === 'ping') resultado = await pingar(String(c.ip || ''));
          else if (c.tipo === 'snmp') {
            if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(c.ip || ''))) throw new Error('IP inválido');
            resultado = await snmp.lerEquipamento(String(c.ip), String(c.comunidade || ''), Array.isArray(c.portas) ? c.portas.map(String) : []);
          } else if (c.tipo === 'walk') {
            // diagnóstico (só o administrador do painel): lista os OIDs de uma árvore
            if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(c.ip || '')) || !oidOk(c.oid)) throw new Error('IP ou OID inválido');
            resultado = (await snmp.walk(String(c.ip), String(c.comunidade || ''), String(c.oid), Math.min(3000, Number(c.limite) || 500))).map((v) => [v.oid, typeof v.valor === 'object' ? String(v.valor) : v.valor]);
          } else if (c.tipo === 'portas') {
            if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(c.ip || ''))) throw new Error('IP inválido');
            resultado = await snmp.listarPortas(String(c.ip), String(c.comunidade || ''));
          } else throw new Error('comando desconhecido');
        } catch (e) { erro = e.message; }
        try { await api('POST', '/api/coletor/resposta', { id: c.id, erro, resultado }); } catch (e) { falhou('resposta', e); }
      })();
    }
  }
}

log(`guardando leituras em ${PASTA_FILA} quando o painel estiver fora (até ${DIAS_GUARDAR} dias)`);
log(`Duzi Monitoramento coletor ${VERSAO} iniciado (${os.hostname()}), painel ${URL_PAINEL}`);
cicloPing(); cicloSnmp(); cicloComandos();
