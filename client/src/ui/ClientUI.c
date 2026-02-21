#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>

#include "ClientUI.h"
#include "Client_Connect.h"
#include "Client_Dispatcher.h"
#include "ClientTLS.h"

#define IP_LEN 16
#define PORT_LEN 16

static void
showMenu (void) //меню клиента
{
    printf ("\n=== Client Menu ===\n");
    printf ("1. Connect to server\n");
    printf ("2. Exit\n");
    printf ("Select option: ");
}

static int
readLine (char *buf, size_t size) //функция чтения и записи в буфер
{
    if (!fgets (buf, size, stdin))
        {
            buf[0] = '\0';
            return -1; // EOF или ошибка
        }
    buf[strcspn (buf, "\n")] = '\0';
    return 0;
}

void
Run_ClientUI (void) //запуск UI
{
    int choice;
    int sockfd = -1;

    char ip[IP_LEN] = "127.0.0.1"; //адрес по умолчанию
    char port[PORT_LEN] = "8080"; //порт по умолчанию

    while (1) //цикл с выбором команды
        {
            showMenu ();

            if (scanf ("%d", &choice) != 1)
                {
                    while (getchar () != '\n')
                        ;
                    continue;
                }
            getchar ();

            switch (choice)
                {
                case 1: //подключение  к серверу
                    if (sockfd != -1)
                        {
                            printf ("Already connected\n");
                            break;
                        }

                    printf ("Enter server IP [%s]: ", ip);
                    fflush(stdout);
                    char input[IP_LEN];
                    if (readLine (input, sizeof (input)) == 0 && strlen (input) > 0)
                        {
                            strncpy (ip, input, IP_LEN - 1);
                            ip[IP_LEN - 1] = '\0';
                        }

                    printf ("Enter server port [%s]: ", port);
                    fflush(stdout);
                    if (readLine (input, sizeof (input)) == 0 && strlen (input) > 0)
                        {
                            strncpy (port, input, PORT_LEN - 1);
                            port[PORT_LEN - 1] = '\0';
                        }
                    
                    printf ("Connecting to %s:%s...\n", ip, port);

                    sockfd = Connect (ip, port); //подключаем
                    if (sockfd == -1)
                        {
                            break;
                        }
                        
                    SSL_CTX* tls_ctx = Client_TLS_Context_Init();
                    if (!tls_ctx)
                        {
                            fprintf(stderr, "Failed to create TLS context\n");
                            close(sockfd);
                            sockfd = -1;
                            break;
                        }
                        
                    SSL* ssl = Client_TLS_Run(tls_ctx, sockfd);
                    if (!ssl)
                        {
                            fprintf(stderr, "TLS handshake failed\n");
                            SSL_CTX_free(tls_ctx);
                            close (sockfd);
                            sockfd = -1;
                            break;
                        }
                        
                    printf ("\n[TLS connection established]\n");
                    printf ("Connected to %s:%s with TLS encryption\n", ip, port);
                    Server_Command_Handler (ssl); //обработчик команд
                    Client_TLS_Shutdown(ssl);
                    SSL_CTX_free(tls_ctx);
                    close (sockfd);
                    sockfd = -1;
                    printf ("\n[Disconnected]\n");
                    break;

                case 2: //выход
                    if (sockfd != -1)
                        {
                            close (sockfd);
                        }
                    printf ("Exit program\n");
                    return;

                default:
                    printf ("Unknown option\n");
                }
        }
}
