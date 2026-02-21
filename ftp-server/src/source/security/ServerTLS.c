#include "ServerTLS.h"

void Server_TLS_Init(void) 
{ 
    SSL_library_init(); 
    SSL_load_error_strings(); 
    OpenSSL_add_all_algorithms(); 
} 

SSL_CTX* Server_TLS_Context_Init() 
{ 
    const SSL_METHOD* method = TLS_server_method();
    SSL_CTX* ctx = SSL_CTX_new(method); 
    if (!ctx)    { 
        ERR_print_errors_fp(stderr); 
        return NULL; 
    } 

    if (SSL_CTX_use_certificate_file(ctx, CERT_PATH, SSL_FILETYPE_PEM) <= 0)    { 
        ERR_print_errors_fp(stderr); 
        SSL_CTX_free(ctx); 
        return NULL; 
    } 
    if (SSL_CTX_use_PrivateKey_file(ctx, KEY_PATH, SSL_FILETYPE_PEM) <= 0)    {
         ERR_print_errors_fp(stderr); 
         SSL_CTX_free(ctx); 
         return NULL; 
    } 
    if (!SSL_CTX_check_private_key(ctx))    { 
        fprintf(stderr, "Private key does not match the certificate public key\n"); 
        SSL_CTX_free(ctx); 
        return NULL; 
    } 
    return ctx; 
} 

SSL* Server_TLS_Run(SSL_CTX* ctx, int sock) 
{ 
    SSL* ssl = SSL_new(ctx); 
    if (!ssl) {
        fprintf(stderr, "[TLS] SSL_new failed\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }
    
    SSL_set_fd(ssl, sock); 
    fprintf(stderr, "[TLS] Starting SSL_accept on socket %d...\n", sock);
    
    int ret = SSL_accept(ssl);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        fprintf(stderr, "[TLS] SSL_accept failed with ret=%d, error=%d\n", ret, err);
        ERR_print_errors_fp(stderr); 
        SSL_free(ssl); 
        return NULL; 
    }
    
    fprintf(stderr, "[TLS] Handshake successful!\n");
    return ssl; 
} 

void Server_TLS_Shutdown(SSL *ssl)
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