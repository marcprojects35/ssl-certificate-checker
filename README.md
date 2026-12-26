# ssl-certificate-checker

Confira o certificado TLS dos seus domínios antes de ele vencer — não
depois que o seu usuário já viu o aviso de "site inseguro".

## O problema

Certificado tem data para morrer, e quase ninguém anota essa data. A
renovação automática falha em silêncio (DNS mudou, desafio HTTP quebrou,
o cron parou) e o primeiro sintoma é o navegador barrando o seu site.
Você descobre pelo cliente, no pior horário possível.

## O que a ferramenta faz

Ela conecta no host com SNI, lê o certificado que o servidor apresenta e
responde o que você precisa para agir:

- quantos dias faltam para vencer (e a data exata);
- quem emitiu e para quais nomes o certificado vale (SANs);
- se o certificado realmente cobre o host que você consultou, incluindo
  curinga de um nível (`*.exemplo.com.br` cobre `api.exemplo.com.br`,
  não cobre `a.b.exemplo.com.br`);
- protocolo e cifra negociados na conexão.

## Uso

```bash
python ssl_certificate_checker.py exemplo.com.br
python ssl_certificate_checker.py exemplo.com.br api.exemplo.com.br:8443
python ssl_certificate_checker.py --warn-days 45 --json exemplo.com.br
```

Saída:

```text
[AVISO] exemplo.com.br:443
  vence em 15 dia(s) (2027-01-10)
  emissor: organizationName=Let's Encrypt
  cobre: exemplo.com.br, www.exemplo.com.br
  protocolo: TLSv1.3 · cifra: TLS_AES_256_GCM_SHA384
  problema: vence em 15 dia(s) — renove agora
```

## Código de saída

Pensado para você rodar no cron ou no CI e só ser chamado quando importa:

| Código | Significado |
|---|---|
| `0` | todos os certificados saudáveis |
| `1` | algum vencendo, vencido ou sem cobrir o host |
| `2` | não foi possível conectar ou ler algum certificado |

## Decisões técnicas e trade-offs

- **Só biblioteca padrão.** `ssl` e `socket` resolvem; você roda em
  qualquer servidor com Python 3.10+, sem instalar nada.
- **Verificação de cadeia ligada, de propósito.** Se o certificado
  estiver vencido ou for autoassinado, o handshake falha e você recebe
  esse erro traduzido como crítico — em vez de um relatório otimista
  sobre um certificado que o navegador vai recusar. O preço: para
  inspecionar um certificado já inválido em detalhe, você ainda vai
  precisar do `openssl s_client`. Para o seu alerta de vencimento, o
  veredito é o que importa.
- **A janela de aviso é sua.** O padrão é 30 dias; se a sua renovação
  depende de outra equipe, suba para 45 ou 60 com `--warn-days` e ganhe
  tempo de reação de verdade.

## Testes

```bash
python -m pytest test_ssl_certificate_checker.py
```

Os testes são offline: eles exercitam a avaliação do certificado
(saudável, vencendo, vencido, host fora do SAN, curinga) sem abrir
conexão de rede.
