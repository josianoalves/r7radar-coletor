# Duzi Monitoramento · coletor (r7radar-proxy)

Programa que fica na rede do provedor: pinga e lê o SNMP dos equipamentos e manda os dados
por HTTPS para o painel do Duzi Monitoramento. Só usa conexão de saída (não precisa de VPN nem de porta aberta).

Versão: **1.6.0**

## Instalar (Ubuntu / Debian)

O comando completo, com o token do provedor, é gerado no Duzi Monitoramento (provedor → **Coletor**):

```bash
curl -fsSL https://raw.githubusercontent.com/josianoalves/r7radar-coletor/main/instalar.sh | sudo bash -s -- <TOKEN>
```

O instalador baixa o Node.js (se precisar), coloca o coletor em `/opt/r7radar-coletor`,
a configuração em `/etc/r7radar-coletor.json` (permissão 600) e cria o serviço `r7radar-coletor`.

## Atualizar

```bash
curl -fsSL https://raw.githubusercontent.com/josianoalves/r7radar-coletor/main/instalar.sh | sudo bash
```

O coletor também se atualiza sozinho quando o painel tem uma versão nova.

## Ver o log

```bash
journalctl -u r7radar-coletor -f
```

## Remover

```bash
sudo systemctl disable --now r7radar-coletor
sudo rm -rf /opt/r7radar-coletor /var/lib/r7radar-coletor /etc/r7radar-coletor.json /etc/systemd/system/r7radar-coletor.service
sudo systemctl daemon-reload
```

Este repositório não guarda senhas, tokens nem dados de clientes: o token fica só na máquina do provedor.
