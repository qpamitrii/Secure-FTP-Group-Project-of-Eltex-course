#define _POSIX_C_SOURCE 200112L

#include "Client_Connect.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>

#define BUFSIZE 1024

int
Connect (const char *host, const char *port) //функция подключения
{
    struct addrinfo filters; //структура для конфигурации сокета
    struct addrinfo *res; //для хранения списка адресов
    struct addrinfo *p; //для перемещения по списку адресов
    int sockfd = -1;
    int status;

    memset (&filters, 0, sizeof (filters));
    filters.ai_family = AF_INET; //ipv4
    filters.ai_socktype = SOCK_STREAM; //TCP

    status = getaddrinfo (host, port, &filters, &res); //получаем и записываем в res список адресов
    if (status != 0)
        {
            fprintf (stderr, "getaddrinfo error: %s (host='%s', port='%s')\n", 
                     gai_strerror (status), host ? host : "NULL", port ? port : "NULL");
            return -1;
        }

    for (p = res; p != NULL; p = p->ai_next) //идём по списку адресов и подключаем подходящии
        {
            sockfd = socket (p->ai_family, p->ai_socktype, p->ai_protocol);
            if (sockfd == -1)
                {
                    perror ("socket");
                    continue;
                }

            if (connect (sockfd, p->ai_addr, p->ai_addrlen) == -1)
                {
                    perror ("connect");
                    close (sockfd);
                    sockfd = -1;
                    continue;
                }

            break;
        }

    freeaddrinfo (res); //очиска списка

    if (sockfd == -1)
        {
            fprintf (stderr, "Failed to connect\n");
            return -1;
        }

    printf ("Connected\n");
    char buf[BUFSIZE];

    return sockfd;
}

    
