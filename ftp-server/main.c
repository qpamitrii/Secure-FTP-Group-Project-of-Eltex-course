#include "Header.h"
#include "Server.h"
#include "Users.h"
#include "LsServer.h"
#include "HandlerClient.h"
#include "Logger.h"
#include "ServerTLS.h"

int global_client_id = 0;

//обработчик сигнала завершения
void Cleanup() 
{
    Free_Users_DB();
    Cleanup_Semaphore();
    printf("\nThe server is stopped\n");
    _exit(0);
}

int main(void) 
{
    signal(SIGINT, Cleanup);
    Unlock_Semaphore();

    Load_Server();
    Init_Users_DB();

    Load_Users();

    Server_TLS_Init();
    SSL_CTX* tls_ctx = Server_TLS_Context_Init();

    pthread_t monitor_th, server_th, admin_th;     //monitor_th, server_th - мониторинг изменений файлов
    pthread_create(&monitor_th, NULL, Config_Monitor_Thread, NULL);
    pthread_detach(monitor_th);

    pthread_create(&server_th, NULL, Config_Server_Thread, NULL);
    pthread_detach(server_th);

    pthread_create(&admin_th, NULL, List_Users_On_Server, NULL);
    pthread_detach(admin_th);

    int server_sock = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(server_conf.port);

    if (bind(server_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0)    {
        perror("Bind failed"); 
        Log_Event(LOG_SERVER_ERROR, "Bind failed");
        return 1;
    }

    listen(server_sock, 5);
    printf("[System] Server listening on port %d...\n", server_conf.port);

    struct sockaddr_in client_addr;
    socklen_t len = sizeof(client_addr);

    while (1)    {
        int client_fd = accept(server_sock, (struct sockaddr *)&client_addr, &len);
        if (client_fd < 0) continue;
        printf("[System] client connected\n");


        SSL* ssl = Server_TLS_Run(tls_ctx, client_fd);
        if (!ssl) {
            fprintf(stderr, "[System] TLS handshake failed\n");
            close(client_fd);
            continue;
        }

        global_client_id++;
        ClientContext *ctx = malloc(sizeof(ClientContext));
        
        ctx->socket = client_fd;
        ctx->address = client_addr;
        ctx->id = global_client_id;
        ctx->ssl = ssl;

        pthread_t th;
        pthread_create(&th, NULL, Handle_Client, (void *)ctx);
        pthread_detach(th);
    }

    Cleanup();
    return 0;
}