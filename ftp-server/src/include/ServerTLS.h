#ifndef SERVERTLS_H
#define SERVERTLS_H
#include <openssl/ssl.h>
#include <openssl/err.h>

#define CERT_PATH "src/certs/server.crt"
#define KEY_PATH "src/certs/server.key"

void Server_TLS_Init(void);
SSL_CTX* Server_TLS_Context_Init();
SSL* Server_TLS_Run(SSL_CTX* ctx, int sock);
void Server_TLS_Shutdown(SSL *ssl);

#endif