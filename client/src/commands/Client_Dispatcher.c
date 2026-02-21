#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "Protocol.h"
#include "ClientTLS.h"

#define BUF_SIZE 4096


void
Receive_and_Print (SSL* ssl)
{
    ProtoHeader hdr;
    void *payload = NULL;

    Recv_Packet (ssl, &hdr, &payload);
    printf ("\n[Server]\n%s", (char *) payload);
    free (payload);
}

int
Write_to_Socket (SSL* ssl, uint16_t cmd, uint16_t status)
{
    char buf[BUF_SIZE];
    if (!fgets (buf, sizeof(buf), stdin))
        return -1;

    buf[strcspn (buf, "\r\n")] = '\0';

    if (Send_Packet (ssl, cmd, status, buf, strlen (buf)) < 0)
        {
            perror ("[Client] Send_Packet");
            return -1;
        }

    memset (buf, 0, sizeof(buf));
    return 0;
}


void
Recive_file (SSL* ssl, const char *filename) //обработка получения файла
{
    if (!filename || !*filename)
    {
        fprintf (stderr, "[Client] Recivefile: empty filename\n");
        return;
    }

    
    ProtoHeader hdr; 
    void *payload = NULL;
    if (Recv_Packet (ssl, &hdr, &payload) < 0) //получения ответа от сервера
    {
        perror ("[Client] Recv_Packet");
        free (payload);
        return;
    }

    if (hdr.type != CMD_GET) //проверка команд
    {
        fprintf (stderr, "[Client] Unexpected response type %u\n", hdr.type);
        if (payload)
        {
            fprintf (stderr, "%s\n", (char *) payload);
        }
        free (payload);
        return;
    }

    if (hdr.status != ST_OK) //проверка статуса
    {   
        printf("[server] %s", (char *) payload);
        fprintf (stderr, "[Client] GET failed: %s\n",
                 payload ? (char *) payload : "unknown");
        free (payload);
        return;
    }
    
    // Освобождаем payload от ответа
    free (payload);
    payload = NULL;
    
    // Получаем второй пакет с данными файла
    if (Recv_Packet (ssl, &hdr, &payload) < 0)
    {
        perror ("[Client] Recv_Packet file data");
        free (payload);
        return;
    }

    FILE *fp = fopen (filename, "wb"); //открываем файл для записи
    if (!fp)
    {
        perror ("[Client] fopen");
        free (payload);
        return;
    }

    size_t wrote = fwrite (payload, 1, hdr.length, fp); //запиываем данные в файл
    fclose (fp);
    free (payload);

    if (wrote == hdr.length)
    {
        printf ("[Client] File received: %s (%u bytes)\n", filename,
                hdr.length);
    }
    else
    {
        fprintf (stderr, "[Client] Write error: wrote %zu of %u\n", wrote,
                 hdr.length);
    }
}

void
Send_file (SSL* ssl, char *filename, const char *basename) //обработка отправки файлов
{
    if (!filename || !*filename)
    {
        fprintf (stderr, "[Client] Sendfile: empty filename\n");
        return;
    }

    FILE *fp = fopen (filename, "rb"); //открываем файл для чтения
    if (!fp)
    {
        perror ("[Client] fopen");
        return;
    }

    if (fseek (fp, 0, SEEK_END) != 0)
    {
        perror ("[Client] fseek");
        fclose (fp);
        return;
    }
    long lsize = ftell (fp); //записываем размер
    if (lsize < 0)
    {
        perror ("[Client] ftell");
        fclose (fp);
        return;
    }
    rewind (fp);

    // Используем basename (имя без пути) для отправки
    const char *name_to_send = basename ? basename : filename;
    uint32_t fsize = (uint32_t) lsize;
    uint32_t name_len = (uint32_t) strlen (name_to_send) + 1;
    uint32_t total_len = name_len + fsize;

    void *payload = malloc (total_len); //выделяем память для файла и создаём буфер
    if (!payload)
    {
        perror ("[Client] malloc");
        fclose (fp);
        return;
    }

    
    memcpy (payload, name_to_send, name_len); //записываем название файла (без пути)
    if (fsize > 0)
    {
        size_t r = fread ((char *) payload + name_len, 1, fsize, fp); //записываем в буфер файл
        if (r != fsize)
        {
            fprintf (stderr, "[Client] fread error %zu != %u\n", r, fsize);
            free (payload);
            fclose (fp);
            return;
        }
    }
    fclose (fp);

    if (Send_Packet (ssl, CMD_PUT, ST_OK, payload, total_len) < 0) //отправляет в сокет
    {
        perror ("[Client] Send_Packet CMD_PUT");
        free (payload);
        return;
    }
    free (payload);

    ProtoHeader resp; //загаловок для принятия сообщения об отправке
    void *rpay = NULL;
    if (Recv_Packet (ssl, &resp, &rpay) < 0)
    {
        perror ("[Client] Recv_Packet after PUT");
        free (rpay);
        return;
    }

    if (resp.status == ST_OK)
    {
        printf ("[Client] Upload OK\n");
    }
    else
    {
        printf ("[Client] Upload failed: %s\n",
                rpay ? (char *) rpay : "unknown");
    }

    free (rpay);
}

void
Server_Command_Handler (SSL* ssl) //обработка команд
{
    char buf[BUF_SIZE];
    ProtoHeader hdr;
    void* binary_answer = NULL;

    if (Recv_Packet(ssl, &hdr, &binary_answer) < 0)
    {
        perror ("[Client] Recv_Packet");
        free (binary_answer);
        return;
    }
    
    if (binary_answer && hdr.length > 0) {
        printf("\n[Server]\n%s",(char*)binary_answer);
    } else {
        printf("[Server] Empty greeting received\n");
    }
    fflush(stdout);
    free(binary_answer);


    printf ("\n=== Server Commands ===\n");
    printf ("\n[Client] Ready. Commands: AUTH <user> <pass>, LIST, GET <file>, "
            "PUT <localfile>, QUIT\n");

    while (1)
    {
        printf ("> ");
        if (!fgets (buf, sizeof (buf), stdin))
        {
            break;
        }
        buf[strcspn (buf, "\r\n")] = '\0';

        if (strncmp (buf, "AUTH ", 5) == 0) 
        {

            if (Send_Packet(ssl, CMD_AUTH, ST_OK, buf + 5, strlen (buf + 5)) < 0)
            {
                perror ("[Client] Send_Packet AUTH");
                break;
            }
           
            memset(buf, 0, sizeof(buf));
            if (Recv_Packet(ssl, &hdr, &binary_answer) < 0)
            {
                perror ("[Client] Recv_Packet");
                free (binary_answer);
                break;
            }
            
            if (binary_answer && hdr.length > 0) {
                printf("\n[Server]\n%s",(char*)binary_answer);
            }
            fflush(stdout);
            free(binary_answer);
            continue;
        }

        if (strcmp (buf, "LIST") == 0) 
        {
            
            if (Send_Packet(ssl, CMD_LIST, ST_OK, NULL, 0) < 0)
            {
                perror ("[Client] Send_Packet LIST");
                break;
            }
            
            memset(buf, 0, sizeof(buf));
            if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
            {
                perror ("[Client] Recv_Packet");
                free (binary_answer);
                break;
            }

            if (binary_answer && hdr.length > 0) {
                printf("\n[Server]\n%s",(char *)binary_answer);
            }
            fflush(stdout);
            free(binary_answer);
            continue;
        }

        if (strcmp (buf, "ADMIN") == 0)
        {
            if (Send_Packet(ssl,CMD_ADMIN, ST_OK, NULL, 0) < 0)
                {
                    perror ("[Client] Send_Packet ADMIN");
                    break;
                }
            memset (buf, 0, sizeof (buf));


            // Проверка прав администратора
            if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
                {
                    perror ("[Client] Recv_Packet");
                    free (binary_answer);
                    break;
                }
                printf ("%s", (char *) binary_answer);
                free (binary_answer);

            char choice[10];
            fgets (choice, sizeof (choice), stdin);
            Send_Packet(ssl, CMD_ADMIN, ST_OK, choice, strlen (choice));
            int choise_int = atoi (choice);
            
            // Меню администратора
            switch (choise_int)
                {
                case 1:                         // Просмотр списка пользователей
                    printf ("\n=== Users List ===\n");

                    while (1)
                        {
                            if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
                                {
                                    free (binary_answer);
                                    break;
                                }

                            printf ("%s", (char *) binary_answer);

                            if (strstr ((char *) binary_answer, "200 "))
                                {
                                    free (binary_answer);
                                    break;
                                }

                            free (binary_answer);
                        }

                    printf ("=== End of List ===\n");
                    break;
                case 2:                         // Редактирование пользователя
                    printf ("\n=== Users List ===\n");

                    while (1)
                        {
                            if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
                                {
                                    free (binary_answer);
                                    break;
                                }

                            printf ("%s", (char *) binary_answer);

                            if (strstr ((char *) binary_answer, "Enter number:"))
                                {
                                    free (binary_answer);
                                    break;
                                }

                            free (binary_answer);
                        }

                    printf ("\n=== End of List ===\n");

                    char choice[10];
                    fgets (choice, sizeof (choice), stdin);
                    Send_Packet (ssl, CMD_ADMIN, ST_OK, choice, strlen (choice));

                    Receive_and_Print(ssl);

                    char choice_role_edition[10];
                    fgets (choice_role_edition, sizeof (choice_role_edition), stdin);
                    Send_Packet (ssl, CMD_ADMIN, ST_OK, choice_role_edition, strlen (choice_role_edition));
                    int choice_role_edition_int = atoi (choice_role_edition);
                    
                    // Подменю редактирования пользователя
                    switch (choice_role_edition_int)
                        {
                        case 1:                 // Изменение роли пользователя
                            Receive_and_Print (ssl);
                            if (!fgets (buf, sizeof (buf), stdin))
                                {
                                    break;
                                }
                            buf[strcspn (buf, "\r\n")] = '\0';
                            if (Send_Packet (ssl, CMD_ADMIN, ST_OK, buf, strlen(buf)) < 0)
                                {
                                    perror ("[Client] Send_Packet ROLE");
                                    break;
                                }
                            memset (buf, 0, sizeof (buf));

                            Receive_and_Print (ssl);

                            Recv_Packet (ssl, &hdr, &binary_answer);

                            if (hdr.length > 0)
                                {
                                    printf ("%s", (char*)binary_answer);

                                    if (strstr ((char*)binary_answer,
                                                "200 you have logged out"))
                                        {
                                            printf ("\n=== Возврат в главное меню ===\n");
                                            break;
                                        }
                                    free(binary_answer);
                                }

                            break;

                        case 2:                 // Изменение лимита пользователя

                            Receive_and_Print (ssl);
                            if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                                break;

                            Receive_and_Print (ssl);

                            Recv_Packet (ssl, &hdr, &binary_answer);

                            if (hdr.length > 0)
                                {
                                    printf ("%s", (char*)binary_answer);

                                    if (strstr ((char*)binary_answer,
                                                "200 you have logged out"))
                                        {
                                            printf ("\n=== Возврат в главное меню ===\n");
                                            break;
                                        }
                                    free(binary_answer);
                                }

                            break;

                        case 3:                 // Блокировка пользователя

                            Receive_and_Print (ssl);
                            if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                                break;

                            Recv_Packet (ssl, &hdr, &binary_answer);
                            printf ("\n[Server]\n%s", (char *) binary_answer);
                            free (binary_answer);

                            Recv_Packet (ssl, &hdr, &binary_answer);

                            if (hdr.length > 0)
                                {
                                    printf ("%s", (char*)binary_answer);

                                    if (strstr ((char*)binary_answer,
                                                "200 you have logged out"))
                                        {
                                            printf ("\n=== Возврат в главное меню ===\n");
                                            break;
                                        }
                                    free(binary_answer);
                                }

                            break;

                        case 4:                 // Разблокировка пользователя
                            ProtoHeader hdr4;
                            void *payload4 = NULL;
                            Receive_and_Print (ssl);
                            if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                                break;

                            Receive_and_Print (ssl);

                            Recv_Packet (ssl, &hdr, &binary_answer);

                            if (hdr.length > 0)
                                {
                                    printf ("%s", (char*)binary_answer);

                                    if (strstr ((char*)binary_answer,
                                                "200 you have logged out"))
                                        {
                                            printf ("\n=== Возврат в главное меню ===\n");
                                            break;
                                        }
                                    free(binary_answer);
                                }

                            break;
                        default:
                            break;
                        }
                    break;
                case 3:                         // Добавление нового пользователя
                    Receive_and_Print (ssl);

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);


                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);


                    Recv_Packet (ssl, &hdr, &binary_answer);

                    if (hdr.length > 0)
                        {
                            printf ("%s", (char*)binary_answer);

                            if (strstr ((char*)binary_answer,
                                        "200 you have logged out"))
                                {
                                    printf ("\n=== Возврат в главное меню ===\n");
                                    break;
                                }
                            free(binary_answer);
                        }

                    break;

                case 4:                         // Удаление пользователя
                    ProtoHeader hdr4;
                    void *user_delete = NULL;
                    Receive_and_Print (ssl);

                    Receive_and_Print (ssl);


                    if (!fgets (buf, sizeof (buf), stdin))
                        {
                            break;
                        }

                    if (Send_Packet (ssl, CMD_ADMIN, ST_OK,  buf, strlen (buf)) < 0)
                        {
                            perror ("[Client] Send_Packet ROLE");
                            break;
                        }
                    memset (buf, 0, sizeof (buf));

                    Receive_and_Print (ssl);

                    if (Write_to_Socket (ssl, CMD_ADMIN, ST_OK) < 0)
                        break;

                    Receive_and_Print (ssl);


                    Recv_Packet (ssl, &hdr, &binary_answer);

                    if (hdr.length > 0)
                        {
                            printf ("%s", (char*)binary_answer);

                            if (strstr ((char*)binary_answer,
                                        "200 you have logged out"))
                                {
                                    printf ("\n=== Возврат в главное меню ===\n");
                                    break;
                                }
                            free(binary_answer);
                        }

                    break;
                default:
                    break;
                }

            continue;
        }


        if (strcmp (buf, "HELP") == 0)
            {
                if (Send_Packet (ssl, CMD_HELP, ST_OK, NULL, 0) < 0)
                    {
                        perror ("[Client] Send_Packet HELP");
                        break;
                    }
                if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
                    {
                        perror ("[Client] Recv_Packet");
                        break;
                    }
                printf ("\n[Server]\n%s", (char*) binary_answer);
                memset (buf, 0, sizeof (buf));
                free (binary_answer);                
                continue;
            }

        if (strcmp (buf, "ROLE") == 0)
            {
                if (Send_Packet(ssl, CMD_ROLE, ST_OK, NULL, 0) < 0)
                    {
                        perror ("[Client] Send_Packet ROLE");
                        break;
                    }

                Recv_Packet (ssl, &hdr, &binary_answer);
                printf ("\n[Server]\n%s", (char *) binary_answer);
                memset (buf, 0, sizeof (buf));
                free (binary_answer);
                continue;            }

        if (strncmp(buf, "GET ", 4) == 0) {
            char fname[BUF_SIZE];
            strncpy(fname, buf + 4, BUF_SIZE - 1);
            fname[BUF_SIZE - 1] = '\0';
            
            // Remove trailing newline
            size_t len = strlen(fname);
            if (len > 0 && fname[len - 1] == '\n') {
                fname[len - 1] = '\0';
            }
    
            if (Send_Packet(ssl, CMD_GET, ST_OK, fname, strlen(fname)) < 0)
            {
                perror ("[Client] Send_Packet GET");
                break;
            }
            memset(buf, 0, sizeof(buf));
            
            Recive_file(ssl, fname);
            continue;
        }

        if (strncmp (buf, "PUT ", 4) == 0)
        {
            char local[BUF_SIZE];
            strncpy(local, buf + 4, BUF_SIZE - 1);
            local[BUF_SIZE - 1] = '\0';
            
            // Remove trailing newline
            size_t len = strlen(local);
            if (len > 0 && local[len - 1] == '\n') {
                local[len - 1] = '\0';
            }

            // Извлекаем только имя файла без пути для отправки на сервер
            char *basename = strrchr(local, '/');
            if (!basename) {
                basename = strrchr(local, '\\');
            }
            const char *filename_to_send = basename ? (basename + 1) : local;

            if (Send_Packet(ssl, CMD_PUT, ST_OK, filename_to_send, strlen(filename_to_send)) < 0)
            {
                perror ("[Client] Send_Packet PUT");
                break;
            }
            
            memset(buf, 0, sizeof(buf));
            if (Recv_Packet (ssl, &hdr, &binary_answer) < 0)
            {
                perror ("[Client] Recv_Packet");
                free (binary_answer);
                break;
            }
            
            if (hdr.status == ST_DENIED) 
            {
                printf("[server] %s", (char*) binary_answer);
                free(binary_answer);
                continue;
            } 
            if (binary_answer && hdr.length > 0) {
                printf("\n[Server]\n%s",(char *)binary_answer);
            }
            fflush(stdout);
            free(binary_answer);

            // Отправляем файл с полным путем (local) для чтения, но basename для имени в пакете
            Send_file (ssl, local, filename_to_send);
            continue;
        }

        if (strcmp (buf, "QUIT") == 0)
        {
            Send_Packet (ssl, CMD_QUIT, ST_OK, NULL, 0);
            break;
        }

        printf ("Unknown command\n");
    }
}
