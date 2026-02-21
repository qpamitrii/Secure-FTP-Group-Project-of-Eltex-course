#define _POSIX_C_SOURCE 200112L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "Client_Connect.h"

void Test_Connect_To_Localhost(void) {//создаем тестовый сервер на localhost
    int server_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(server_sock != -1);
    
    struct sockaddr_in server_addr = {0};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_addr.sin_port = htons(0); 
    
    assert(bind(server_sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) == 0);
    assert(listen(server_sock, 1) == 0);
    
    //получаем назначенный порт
    socklen_t addrlen = sizeof(server_addr);
    getsockname(server_sock, (struct sockaddr*)&server_addr, &addrlen);
    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%d", ntohs(server_addr.sin_port));
    
    //подключаемся
    int client_sock = Connect("127.0.0.1", port_str);
    
    //проверяем результат
    assert(client_sock != -1);
    
    //принимаем соединение
    int tmp_sock = accept(server_sock, NULL, NULL);
    if (tmp_sock != -1) {
        close(tmp_sock);
    }
    
    //закрываем сокеты
    close(client_sock);
    close(server_sock);
    
    printf("test_connect_to_localhost: passed\n");
}

void Test_Connect_Invalid_Host(void) { //пытаемся подключиться к несуществующему адресу
    int sock = Connect("invalid_host_that_does_not_exist_123", "8080");
    assert(sock == -1); 
    
    printf("test_connect_invalid_host: passed\n");
}

void Test_Connect_Invalid_Port(void) {  //пытаемся подключиться к несуществующему порту
    int sock = Connect("127.0.0.1", "1");
    assert(sock == -1);
    
    printf("test_connect_invalid_port: passed\n");
}

int main(void) {
    Test_Connect_To_Localhost();
    Test_Connect_Invalid_Host();
    Test_Connect_Invalid_Port();
    
    printf("All connection tests passed\n");
    return 0;
}
