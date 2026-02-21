#ifndef CLIENTTLS_H
#define CLIENTTLS_H
#include <openssl/ssl.h>
#include <openssl/err.h>

void Client_TLS_Init(void);
SSL_CTX* Client_TLS_Context_Init();
SSL* Client_TLS_Run(SSL_CTX *ctx, int sock);
void Client_TLS_Shutdown(SSL *ssl);

#endif