// Cliente SNMP v2c mínimo (sem dependências): get e walk (GetBulk) por UDP.
// Usado pelo monitor para ler CPU, memória, temperatura, uptime e sessões PPP dos MikroTik.
const dgram = require('dgram');

// ---------- BER ----------
function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const b = []; while (n > 0) { b.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, val) => Buffer.concat([Buffer.from([tag]), len(val.length), val]);
function int(n) {
  const b = []; do { b.unshift(n & 0xff); n >>= 8; } while (n !== 0 && n !== -1);
  if ((b[0] & 0x80) && n === 0) b.unshift(0);
  return tlv(0x02, Buffer.from(b));
}
function oid(s) {
  const p = s.split('.').map(Number); const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) { const t = [v & 0x7f]; let x = v >>> 7; while (x) { t.unshift((x & 0x7f) | 0x80); x >>>= 7; } out.push(...t); }
  return tlv(0x06, Buffer.from(out));
}
const seq = (...x) => tlv(0x30, Buffer.concat(x));

function ler(buf, i) {
  const tag = buf[i++]; let n = buf[i++];
  if (n & 0x80) { const k = n & 0x7f; n = 0; for (let j = 0; j < k; j++) n = n * 256 + buf[i++]; }
  return { tag, ini: i, fim: i + n };
}
function valor(buf, t) {
  const v = buf.subarray(t.ini, t.fim);
  switch (t.tag) {
    case 0x02: { let n = 0; for (const b of v) n = n * 256 + b; if (v.length && v[0] & 0x80) n -= Math.pow(256, v.length); return n; }
    case 0x41: case 0x42: case 0x43: case 0x46: { let n = 0; for (const b of v) n = n * 256 + b; return n; }
    case 0x04: return v.toString('utf8');
    case 0x06: return oidTexto(v);
    case 0x40: return [...v].join('.');
    case 0x05: return null;
    case 0x80: case 0x81: case 0x82: return undefined; // noSuchObject / noSuchInstance / endOfMibView
    default: return v.toString('hex');
  }
}
function oidTexto(v) {
  const out = [Math.floor(v[0] / 40), v[0] % 40]; let x = 0;
  for (const b of v.subarray(1)) { x = x * 128 + (b & 0x7f); if (!(b & 0x80)) { out.push(x); x = 0; } }
  return out.join('.');
}
function decodificar(buf) {
  const msg = ler(buf, 0); let i = msg.ini;
  const ver = ler(buf, i); i = ver.fim; const com = ler(buf, i); i = com.fim;
  const pdu = ler(buf, i); i = pdu.ini;
  const rid = ler(buf, i); i = rid.fim; const est = ler(buf, i); i = est.fim; const idx = ler(buf, i); i = idx.fim;
  const vbs = ler(buf, i); i = vbs.ini; const lista = [];
  while (i < vbs.fim) { const vb = ler(buf, i); const o = ler(buf, vb.ini); const v = ler(buf, o.fim); lista.push({ oid: valor(buf, o), tag: v.tag, valor: valor(buf, v) }); i = vb.fim; }
  return { id: valor(buf, rid), erro: valor(buf, est), lista };
}

// ---------- pedidos ----------
let proxId = Math.floor(Math.random() * 1e6);
function pedir(host, comunidade, tipo, oids, a = 0, b = 0, { porta = 161, timeout = 2000, tentativas = 2 } = {}) {
  const id = (proxId = (proxId + 1) % 0x7fffffff);
  const pdu = tlv(tipo, Buffer.concat([int(id), int(a), int(b), seq(...oids.map((o) => seq(oid(o), Buffer.from([0x05, 0x00]))))]));
  const msg = seq(int(1), tlv(0x04, Buffer.from(comunidade)), pdu);
  return new Promise((ok, falha) => {
    const s = dgram.createSocket('udp4'); let n = 0, t;
    const fim = (e, r) => { clearTimeout(t); try { s.close(); } catch {} e ? falha(e) : ok(r); };
    const enviar = () => { n++; s.send(msg, porta, host, (e) => e && fim(e)); t = setTimeout(() => (n < tentativas ? enviar() : fim(new Error('SNMP sem resposta (IP, community ou firewall)'))), timeout); };
    s.on('message', (buf) => { try { const r = decodificar(buf); if (r.id !== id) return; fim(null, r); } catch (e) { fim(e); } });
    s.on('error', (e) => fim(e));
    enviar();
  });
}
async function get(host, com, oids) {
  const r = await pedir(host, com, 0xa0, oids);
  const out = {}; for (const v of r.lista) out[v.oid] = v.valor; return out;
}
// walk com GetBulk; para no fim da subárvore ou no limite de linhas
async function walk(host, com, base, limite = 20000) {
  const out = []; let atual = base;
  while (out.length < limite) {
    const r = await pedir(host, com, 0xa5, [atual], 0, 50);
    if (!r.lista.length) break;
    let saiu = false;
    for (const v of r.lista) {
      if (v.valor === undefined || !v.oid.startsWith(base + '.')) { saiu = true; break; }
      out.push(v); atual = v.oid;
    }
    if (saiu) break;
  }
  return out;
}

// ---------- leitura de um MikroTik (funciona em parte para outros equipamentos) ----------
const OID = {
  sysName: '1.3.6.1.2.1.1.5.0', sysUpTime: '1.3.6.1.2.1.1.3.0', sysDescr: '1.3.6.1.2.1.1.1.0',
  cpu: '1.3.6.1.2.1.25.3.3.1.2', stDescr: '1.3.6.1.2.1.25.2.3.1.3', stUnid: '1.3.6.1.2.1.25.2.3.1.4', stTam: '1.3.6.1.2.1.25.2.3.1.5', stUso: '1.3.6.1.2.1.25.2.3.1.6',
  temp: '1.3.6.1.4.1.14988.1.1.3.10.0', tempCpu: '1.3.6.1.4.1.14988.1.1.3.11.0', volt: '1.3.6.1.4.1.14988.1.1.3.8.0',
  gNome: '1.3.6.1.4.1.14988.1.1.3.100.1.2', gValor: '1.3.6.1.4.1.14988.1.1.3.100.1.3', gUnid: '1.3.6.1.4.1.14988.1.1.3.100.1.4',
  ifDescr: '1.3.6.1.2.1.2.2.1.2', ifOper: '1.3.6.1.2.1.2.2.1.8',
  ifHCIn: '1.3.6.1.2.1.31.1.1.1.6', ifHCOut: '1.3.6.1.2.1.31.1.1.1.10', ifHigh: '1.3.6.1.2.1.31.1.1.1.15',
};
// Cisco (IOS / IOS-XE): CPU, memória, temperatura e sessões PPPoE pelas MIBs próprias
const CISCO = {
  cpu1m: '1.3.6.1.4.1.9.9.109.1.1.1.1.7', cpu5s: '1.3.6.1.4.1.9.9.109.1.1.1.1.6',
  cempNome: '1.3.6.1.4.1.9.9.221.1.1.1.1.3', cempUso: '1.3.6.1.4.1.9.9.221.1.1.1.1.18', cempLivre: '1.3.6.1.4.1.9.9.221.1.1.1.1.20',
  poolNome: '1.3.6.1.4.1.9.9.48.1.1.1.2', poolUso: '1.3.6.1.4.1.9.9.48.1.1.1.5', poolLivre: '1.3.6.1.4.1.9.9.48.1.1.1.6',
  senTipo: '1.3.6.1.2.1.99.1.1.1.1', senEscala: '1.3.6.1.2.1.99.1.1.1.2', senPrec: '1.3.6.1.2.1.99.1.1.1.3', senValor: '1.3.6.1.2.1.99.1.1.1.4',
  envTemp: '1.3.6.1.4.1.9.9.13.1.3.1.3',
  sessoes: '1.3.6.1.4.1.9.9.150.1.1.1.0', // cpmActiveSessions? (CISCO-PPPOE-MIB: total de sessões PPPoE ativas)
  ifName: '1.3.6.1.2.1.31.1.1.1.1', ifAlias: '1.3.6.1.2.1.31.1.1.1.18',
};
const sufixo = (v, base) => v.oid.slice(base.length + 1);
const tabela = async (host, com, base, lim = 500) => {
  const m = {}; for (const v of await walk(host, com, base, lim).catch(() => [])) m[sufixo(v, base)] = v.valor; return m;
};
async function lerCisco(host, com, r) {
  // CPU: média de 1 min (5 s se não houver)
  let cpus = Object.values(await tabela(host, com, CISCO.cpu1m, 50)).filter((x) => typeof x === 'number');
  if (!cpus.length) cpus = Object.values(await tabela(host, com, CISCO.cpu5s, 50)).filter((x) => typeof x === 'number');
  if (cpus.length) r.cpu = Math.round(cpus.reduce((a, b) => a + b, 0) / cpus.length);
  // memória: pool "Processor" (contadores HC; senão a MIB antiga)
  const memDe = async (nomeOid, usoOid, livreOid) => {
    const nomes = await tabela(host, com, nomeOid, 50);
    const i = Object.keys(nomes).find((k) => /processor/i.test(String(nomes[k]))) || Object.keys(nomes)[0];
    if (i == null) return false;
    const g = await get(host, com, [`${usoOid}.${i}`, `${livreOid}.${i}`]);
    const uso = g[`${usoOid}.${i}`], livre = g[`${livreOid}.${i}`];
    if (typeof uso !== 'number' || typeof livre !== 'number' || uso + livre <= 0) return false;
    r.memTotal = Math.round((uso + livre) / 1048576); r.memUsada = Math.round(uso / 1048576); r.mem = Math.round((uso / (uso + livre)) * 100);
    return true;
  };
  if (!(await memDe(CISCO.cempNome, CISCO.cempUso, CISCO.cempLivre))) await memDe(CISCO.poolNome, CISCO.poolUso, CISCO.poolLivre);
  // temperatura: sensores em °C da ENTITY-SENSOR-MIB (tipo 8); fica o mais quente. Senão a ENVMON antiga.
  const tipos = await tabela(host, com, CISCO.senTipo);
  const idx = Object.keys(tipos).filter((k) => tipos[k] === 8);
  const idxV = Object.keys(tipos).filter((k) => tipos[k] === 4); // voltsDC
  if (idx.length || idxV.length) {
    const [val, esc, prec] = await Promise.all([CISCO.senValor, CISCO.senEscala, CISCO.senPrec].map((b) => tabela(host, com, b)));
    const conv = (k) => (typeof val[k] !== 'number' ? null : (val[k] * Math.pow(1000, ((typeof esc[k] === 'number' ? esc[k] : 9) - 9) / 3)) / Math.pow(10, typeof prec[k] === 'number' ? prec[k] : 0));
    const volts = idxV.map(conv).filter((v) => v != null && v > 1 && v < 400);
    if (volts.length) r.volt = Math.round(volts[0] * 10) / 10;
    const temps = idx.map((k) => {
      const v = val[k]; if (typeof v !== 'number') return null;
      const e = typeof esc[k] === 'number' ? esc[k] : 9, p = typeof prec[k] === 'number' ? prec[k] : 0;
      return (v * Math.pow(1000, (e - 9) / 3)) / Math.pow(10, p);
    }).filter((t) => t != null && t > 5 && t < 150);
    if (temps.length) r.temp = Math.round(Math.max(...temps));
  }
  if (r.temp == null) {
    const env = Object.values(await tabela(host, com, CISCO.envTemp, 50)).filter((x) => typeof x === 'number' && x > 0 && x < 150);
    if (env.length) r.temp = Math.max(...env);
  }
  // sessões PPPoE ativas
  const s = await get(host, com, [CISCO.sessoes]).catch(() => ({}));
  if (typeof s[CISCO.sessoes] === 'number') r.pppoe = s[CISCO.sessoes];
}

async function lerEquipamento(host, com, portas = []) {
  const ini = Date.now();
  const base = await get(host, com, [OID.sysName, OID.sysUpTime, OID.sysDescr, OID.temp, OID.tempCpu, OID.volt]);
  const r = { nome: base[OID.sysName], uptime: base[OID.sysUpTime] != null ? Math.round(base[OID.sysUpTime] / 100) : null, descr: base[OID.sysDescr] };
  const cisco = /cisco/i.test(String(base[OID.sysDescr] || ''));
  r.marca = cisco ? 'Cisco' : /routeros|mikrotik/i.test(String(base[OID.sysDescr] || '')) ? 'MikroTik' : null;
  if (cisco) return lerComum(host, com, portas, r, ini, true);
  // CPU: média dos núcleos
  const cpus = (await walk(host, com, OID.cpu)).map((v) => v.valor).filter((x) => typeof x === 'number');
  if (cpus.length) r.cpu = Math.round(cpus.reduce((a, b) => a + b, 0) / cpus.length);
  // memória: linha "main memory" (MikroTik) ou "Physical memory"/"RAM"
  const descr = await walk(host, com, OID.stDescr, 200);
  const mem = descr.find((v) => /main memory|physical memory|^ram$/i.test(String(v.valor)));
  if (mem) {
    const i = mem.oid.slice(OID.stDescr.length + 1);
    const m = await get(host, com, [`${OID.stUnid}.${i}`, `${OID.stTam}.${i}`, `${OID.stUso}.${i}`]);
    const un = m[`${OID.stUnid}.${i}`] || 1, tam = m[`${OID.stTam}.${i}`], uso = m[`${OID.stUso}.${i}`];
    if (tam) { r.memTotal = Math.round((tam * un) / 1048576); r.memUsada = Math.round((uso * un) / 1048576); r.mem = Math.round((uso / tam) * 100); }
  }
  // temperatura: tabela de gauges do RouterOS 7 (unidade 1 = °C); senão os OIDs antigos (décimos de grau)
  const gn = await walk(host, com, OID.gNome, 50).catch(() => []);
  if (gn.length) {
    const idx = gn.map((v) => v.oid.slice(OID.gNome.length + 1));
    const gv = await get(host, com, idx.flatMap((i) => [`${OID.gValor}.${i}`, `${OID.gUnid}.${i}`]));
    const temps = idx.map((i, k) => ({ nome: String(gn[k].valor), valor: gv[`${OID.gValor}.${i}`], unid: gv[`${OID.gUnid}.${i}`] })).filter((g) => g.unid === 1 && typeof g.valor === 'number');
    const cpuT = temps.find((g) => /cpu/i.test(g.nome)), outra = temps.find((g) => !/cpu/i.test(g.nome));
    if (outra) r.temp = outra.valor; if (cpuT) r.tempCpu = cpuT.valor;
    const v = idx.map((i, k) => ({ nome: String(gn[k].valor), valor: gv[`${OID.gValor}.${i}`], unid: gv[`${OID.gUnid}.${i}`] })).find((g) => g.unid === 3);
    if (v) r.volt = v.valor / 10;
  }
  if (r.temp == null && typeof base[OID.temp] === 'number') r.temp = base[OID.temp] / 10;
  if (r.tempCpu == null && typeof base[OID.tempCpu] === 'number') r.tempCpu = base[OID.tempCpu] / 10;
  if (r.volt == null && typeof base[OID.volt] === 'number' && base[OID.volt] > 0) r.volt = base[OID.volt] / 10; // RouterOS 6: décimos de volt
  return lerComum(host, com, portas, r, ini, false);
}
// interfaces (sessões PPP do MikroTik e portas das ligações), comum a todas as marcas
async function lerComum(host, com, portas, r, ini, cisco) {
  if (cisco) await lerCisco(host, com, r);
  const ifs = await walk(host, com, OID.ifDescr);
  if (!cisco) {
    // sessões PPP ativas: interfaces dinâmicas "<pppoe-...>", "<l2tp-...>" etc.
    const conta = (pre) => ifs.filter((v) => String(v.valor).startsWith('<' + pre + '-')).length;
    r.pppoe = conta('pppoe'); r.l2tp = conta('l2tp'); r.sstp = conta('sstp'); r.ovpn = conta('ovpn'); r.pptp = conta('pptp');
  }
  r.interfaces = ifs.length;
  // portas das ligações do mapa: estado (up/down) e contadores de bytes, para animar a linha e mostrar o tráfego
  if (portas.length) {
    const nomes = ifs.map((v) => ({ i: v.oid.slice(OID.ifDescr.length + 1), nome: String(v.valor) }));
    if (cisco) {
      // no Cisco a porta pode estar escrita pelo nome curto (Gi0/0/1) ou pela descrição da interface
      const [curto, alias] = await Promise.all([tabela(host, com, CISCO.ifName, 5000), tabela(host, com, CISCO.ifAlias, 5000)]);
      for (const n of nomes.slice()) {
        if (curto[n.i]) nomes.push({ i: n.i, nome: String(curto[n.i]), real: n.nome });
        if (alias[n.i]) nomes.push({ i: n.i, nome: String(alias[n.i]), real: n.nome });
      }
    }
    r.portas = {};
    for (const porta of portas) {
      const n = acharInterface(porta, nomes); if (!n) continue;
      const g = await get(host, com, [`${OID.ifOper}.${n.i}`, `${OID.ifHCIn}.${n.i}`, `${OID.ifHCOut}.${n.i}`, `${OID.ifHigh}.${n.i}`]);
      r.portas[porta] = { nome: n.real || n.nome, up: g[`${OID.ifOper}.${n.i}`] === 1, inOct: g[`${OID.ifHCIn}.${n.i}`], outOct: g[`${OID.ifHCOut}.${n.i}`], mbps: g[`${OID.ifHigh}.${n.i}`], t: Date.now() };
    }
  }
  r.tempoLeitura = Date.now() - ini;
  return r;
}
// acha a interface pelo texto da porta escrito no mapa ("sfp3 - CGNAT CCR", "ether1 (nanmo ip a)", "l2tp-YOTA"…)
function acharInterface(porta, nomes) {
  const norm = (s) => String(s).toLowerCase().replace(/[<>]/g, '').replace(/\s+/g, ' ').trim();
  const p = norm(porta); if (!p) return null;
  const exato = nomes.find((n) => norm(n.nome) === p); if (exato) return exato;
  // sessão PPP de um cliente pelo login dele ("LOGIN" acha "<pppoe-LOGIN>"): só nome exato
  const SESSAO = /^(pppoe|l2tp|sstp|ovpn|pptp)-/;
  const login = nomes.find((n) => String(n.nome).startsWith('<') && norm(n.nome).replace(SESSAO, '') === p); if (login) return login;
  // o nome da interface começa com o texto da porta, ou o texto da porta contém o nome inteiro: fica o nome mais longo
  // (sessão PPP dinâmica "<…>" não entra pelo começo do nome: "pppoe-joao" não pode pegar "<pppoe-joao2>" quando o joao cai)
  const cand = nomes.filter((n) => { const k = norm(n.nome), din = String(n.nome).startsWith('<'); return k.length >= 3 && ((!din && (k.startsWith(p + ' ') || k.startsWith(p + '-'))) || p.includes(k)); });
  return cand.sort((a, b) => b.nome.length - a.nome.length)[0] || null;
}

// lista das portas do equipamento (para escolher a porta do link na tela). Deixa de fora as sessões PPP/VPN dinâmicas.
async function listarPortas(host, com) {
  const T = (base) => tabela(host, com, base, 20000);
  const descr = await T(OID.ifDescr), tipo = await T('1.3.6.1.2.1.2.2.1.3'), nome = await T(CISCO.ifName), alias = await T(CISCO.ifAlias), oper = await T(OID.ifOper), vel = await T(OID.ifHigh);
  return Object.keys(descr).map((i) => ({ nome: String(nome[i] || descr[i]), descr: String(descr[i]), alias: alias[i] ? String(alias[i]) : '', up: oper[i] === 1, mbps: typeof vel[i] === 'number' ? vel[i] : null, tipo: tipo[i] }))
    .filter((p) => p.tipo !== 23 && !/^<|^Virtual-Access|^Vi\d/i.test(p.nome) && !/^<|^Virtual-Access/i.test(p.descr))
    .slice(0, 1500).map(({ tipo: _t, ...p }) => p);
}

module.exports = { get, walk, lerEquipamento, listarPortas };
