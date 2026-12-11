# Protótipo independente de assinatura

Esta pasta contém uma aplicação independente do DentalSuite. Ela recebe um link HTTPS direto para um PDF e um título ou número de contrato, guarda uma cópia fixa do arquivo, cria um link de assinatura de uso único, registra a assinatura desenhada como rubrica visual discreta no canto inferior direito de cada página original e acrescenta um comprovante como última página. O comprovante usa o cabeçalho `CF-Connecting-IP` para registrar o IP público do visitante quando o acesso passa pelo Cloudflare Tunnel. O painel permite abrir ou baixar os PDFs e preparar uma mensagem para WhatsApp.

## Execução local

1. Copie `.env.example` para `.env` e configure `PUBLIC_BASE_URL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD` (mínimo 16 caracteres) e `TOKEN_SECRET` (mínimo 32 caracteres).
2. Garanta que a rede Docker externa `web` exista (`docker network create web`, se necessário).
3. Rode `docker compose up -d --build` dentro desta pasta.
4. Abra `http://localhost:3088/admin` e entre com as credenciais do `.env`.

O Compose carrega automaticamente `signature-prototype/.env`. No Dokploy, configure as variáveis equivalentes, conecte o proxy à rede externa `web` e encaminhe o domínio para a porta interna `3000`. Em produção, `PUBLIC_BASE_URL` deve ser a URL HTTPS pública do serviço.

O painel administrativo usa uma página de login própria e uma sessão protegida por cookie `HttpOnly`, com validade de 12 horas. Após entrar, use **Sair** no cabeçalho para encerrar a sessão.

## Dados e arquivos

O SQLite fica em `/data/signatures.sqlite`; os PDFs originais e assinados ficam em `/data/original` e `/data/signed`. O volume `signature_prototype_data` preserva esse conteúdo entre atualizações do container. Cada arquivo original é baixado no momento em que o pedido é criado, então mudanças posteriores no link de origem não alteram o contrato apresentado.

O link informado deve ser HTTPS público e abrir diretamente um PDF sem senha, com até 25 MB. Não são aceitos endereços de rede privada ou páginas de visualização de terceiros.

## Limites do protótipo

A assinatura é uma imagem manuscrita acompanhada de um registro de data, IP e hash do PDF original. Ela não é certificado ICP-Brasil, autenticação por código, nem assinatura digital qualificada. A aplicação não substitui a avaliação jurídica, nem implementa gestão de retenção ou múltiplos processos de assinatura.
