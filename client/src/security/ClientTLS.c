#include "ClientTLS.h"

void Client_TLS_Init(void)
{
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
}

SSL_CTX* Client_TLS_Context_Init()
{
    const SSL_METHOD *method = TLS_client_method();
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    return ctx;
}

SSL* Client_TLS_Run(SSL_CTX *ctx, int sock)
{
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "[TLS Client] SSL_new failed\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }
    
    SSL_set_fd(ssl, sock);
    fprintf(stderr, "[TLS Client] Starting SSL_connect on socket %d...\n", sock);

    int ret = SSL_connect(ssl);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        fprintf(stderr, "[TLS Client] SSL_connect failed with ret=%d, error=%d\n", ret, err);
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        return NULL;
    }
    
    fprintf(stderr, "[TLS Client] Handshake successful!\n");
    return ssl;
}

void Client_TLS_Shutdown(SSL *ssl)
{
    if (!ssl)    {
        return;
    }

    int ret = SSL_shutdown(ssl);
    if (ret == 0)    {
        SSL_shutdown(ssl);
    }

    SSL_free(ssl);
}