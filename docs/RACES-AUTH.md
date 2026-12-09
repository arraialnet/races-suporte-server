# RACES Suporte V2 — autorização

## Objetivo
Impedir o uso não autorizado da infraestrutura HBBS/HBBR, mesmo por clientes RustDesk originais ou modificados. Código-fonte público não implica acesso público ao serviço.

## Fluxo proposto
1. Técnico autentica-se no painel (senha e MFA).
2. API gera código de seis dígitos, uso único, validade de 10 minutos, com limites de tentativas e geração.
3. Cliente resgata o código por HTTPS e confirma o técnico e o atendimento.
4. API vincula as identidades criptográficas dos dois dispositivos a uma sessão autorizada. O código não é uma credencial de transporte.
5. HBBS valida prova de posse de credencial de sessão e autorização do par antes de encaminhar solicitações de conexão. Não confiar apenas em ID, IP ou chave pública do servidor.
6. HBBR aceita somente tickets de relay emitidos por autoridade confiável, vinculados à sessão, às duas pontas e ao prazo, com proteção contra reutilização. Cada ponta prova sua identidade. Rejeitar relay arbitrário.
7. Encerramento/revogação invalida autorização e interrompe sessões gerenciadas quando aplicável.

## Restrições
- Sem segredo compartilhado fixo embutido nos binários públicos.
- Falhar fechado se a autorização não puder ser validada.
- Cobrir caminhos TCP, UDP e WebSocket aplicáveis; não aceitar caminhos legados sem autorização.
- Limitar registro, tentativas, conexões pendentes, sessões e consumo de relay. Não prometer eliminar tráfego de sondagem ou DDoS.
- Acesso permanente administrativo terá autorização separada; não abrir exceção genérica para clientes antigos.
- Segredos do servidor e da API ficam fora do Git.
- Compatibilidade com cliente oficial do técnico ainda não demonstrada; cliente personalizado é aceitável.
- Conexões P2P já estabelecidas não são necessariamente revogáveis pelo servidor; avaliar relay obrigatório ou controle nas pontas.

## Testes de aceitação
- Técnico autenticado e cliente consentindo: conexão e transferência funcionam.
- Dois clientes originais com endereço e chave pública: não estabelecem sessão nem relay.
- Cliente modificado sem credencial válida: recusado.
- Ticket expirado, reutilizado, adulterado, de outro dispositivo ou de outra sessão: recusado.
- Tentativas de adivinhação de código limitadas; resgate concorrente atômico.
- Falha da API: novas sessões recusadas.
- Revogação e encerramento verificados; medir comportamento P2P e relay.
- Testar ARM64 no Oracle e Windows x64; preservar serviços não relacionados.

## Estado
Especificação inicial, ainda sem implementação. Validar protocolo, versão upstream e testes antes de publicar imagens ou executar alterações no Oracle.
