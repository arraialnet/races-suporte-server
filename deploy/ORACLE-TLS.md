# Renovação do TLS do RACES no Oracle

Esta integração é específica da instalação com Traefik no host, resolvedor
`leresolver`, domínio `windows.sw2.com.br` e contêiner `races-tls` em
modo master-worker. O Traefik continua responsável pela emissão e renovação.
Mantenha a rota HTTPS do auxiliar ACME e o armazenamento persistente.
O serviço sincroniza o certificado já emitido com o HAProxy.

Execute na raiz do repositório do servidor. A primeira etapa só valida a
origem, a cadeia, a chave, a validade, o certificado servido em 443 e a
configuração atual do HAProxy. Não compartilhe o JSON do Traefik nem os PEM.

```sh
sudo python3 -I deploy/sync-traefik-cert.py --check
```

Após sucesso, instale uma cópia de propriedade do root, preserve os PEM
anteriores em diretório privado e faça a primeira sincronização. O timer
só é ativado se o serviço terminar com sucesso.

```sh
(
  set -eu
  backup=$(sudo mktemp -d /etc/races/backup-tls.XXXXXXXX)
  echo "Backup: $backup"
  sudo install -m 600 /etc/races/tls/api.pem /etc/races/tls/relay.pem "$backup/"
  sudo install -d -m 755 /usr/local/lib/races
  sudo install -m 644 deploy/sync-traefik-cert.py /usr/local/lib/races/
  sudo install -m 644 deploy/races-cert-sync.service deploy/races-cert-sync.timer /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl start races-cert-sync.service
  sudo journalctl -u races-cert-sync.service -n 10 --no-pager
  sudo systemctl enable --now races-cert-sync.timer
  sudo systemctl list-timers races-cert-sync.timer --no-pager
)
```

O serviço verifica os certificados de 24443, 24444 e 22118 após recarregar.
Se a configuração ou a verificação falhar, tenta restaurar ambos os arquivos
e recarregar novamente. Em caso de falha, confira o journal e as portas antes
de repetir. Para interromper a automação, use
`sudo systemctl disable --now races-cert-sync.timer`. Se necessário, restaure
os dois PEM do backup privado, valide com
`sudo docker exec races-tls haproxy -c -f /etc/races/haproxy.cfg` e somente
após sucesso execute `sudo docker kill --signal=USR2 races-tls`.
Confirme a validade externamente e monitore falhas do serviço após a renovação.
