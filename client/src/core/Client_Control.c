#include <stdio.h>
#include "Client_Control.h"
#include "ClientUI.h"

static int client_initialzed = 0;

int Client_Init() { //функция инициализации
    printf("\n[Client] Init...\n");

    client_initialzed = 1;
    return 0;
}

void Client_Run() { //функция запуска
    if (!client_initialzed) {
        fprintf(stderr, "\n[Client] Not initialized\n");
        return;
    }

    printf("\n[Client] Run\n");
    Run_ClientUI();
}

void Client_Shutdown() { //функция отключения
    if (!client_initialzed)
        return;
    
    printf("[Client] Shutdown...\n");
    client_initialzed = 0;    
}