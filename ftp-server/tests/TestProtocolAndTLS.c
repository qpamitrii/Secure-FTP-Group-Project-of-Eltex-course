#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <assert.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "ServerTLS.h"
#include "ClientTLS.h"
#include "Protocol.h"  // ProtoHeader, CRC32, Send_Packet, Recv_Packet

#define TEST_PORT 8443

// ======== Серверный поток ========
void* server_thread(void* arg) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(TEST_PORT),
        .sin_addr.s_addr = INADDR_ANY
    };
    bind(sock, (struct sockaddr*)&addr, sizeof(addr));
    listen(sock, 1);

    int client_fd = accept(sock, NULL, NULL);
    assert(client_fd >= 0);

    SSL_CTX *ctx = Server_TLS_Context_Init();
    assert(ctx != NULL);

    SSL *ssl = Server_TLS_Run(ctx, client_fd);
    assert(ssl != NULL);

    // Получаем пакет от клиента
    ProtoHeader hdr;
    void *payload = NULL;
    int ret = Recv_Packet(ssl, &hdr, &payload);
    assert(ret == 0);
    assert(hdr.type == CMD_AUTH);
    assert(hdr.status == ST_OK);
    assert(payload != NULL);
    printf("Server received: %s\n", (char*)payload);

    free(payload);

    // Отправляем ответ
    const char* response = "Hello from server";
    ret = Send_Packet(ssl, CMD_AUTH, ST_OK, response, strlen(response));
    assert(ret == 0);

    Server_TLS_Shutdown(ssl);
    SSL_CTX_free(ctx);
    close(client_fd);
    close(sock);

    return NULL;
}

// ======== Клиентский поток ========
void* client_thread(void* arg) {
    sleep(1); // ждем, пока сервер поднимется

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(TEST_PORT),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    assert(connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0);

    SSL_CTX *ctx = Client_TLS_Context_Init();
    assert(ctx != NULL);

    SSL *ssl = Client_TLS_Run(ctx, sock);
    assert(ssl != NULL);

    // Отправляем пакет серверу
    const char* msg = "Hello from client";
    int ret = Send_Packet(ssl, CMD_AUTH, ST_OK, msg, strlen(msg));
    assert(ret == 0);

    // Получаем ответ
    ProtoHeader hdr;
    void *payload = NULL;
    ret = Recv_Packet(ssl, &hdr, &payload);
    assert(ret == 0);
    assert(payload != NULL);
    printf("Client received: %s\n", (char*)payload);

    free(payload);

    Client_TLS_Shutdown(ssl);
    SSL_CTX_free(ctx);
    close(sock);

    return NULL;
}

// ======== Тестовая функция ========
int main(void) {
    pthread_t server, client;

    pthread_create(&server, NULL, server_thread, NULL);
    pthread_create(&client, NULL, client_thread, NULL);

    pthread_join(server, NULL);
    pthread_join(client, NULL);

    printf("TLS + binary protocol test passed!\n");
    return 0;
}