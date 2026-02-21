#ifndef ROLE_H
#define ROLE_H

#include "Header.h"
#include "Protocol.h"
#include "PrintRoles.h"
#include "ChangeUsersConf.h"

//работа с семафорами
int Unlock_Semaphore();
int Init_Semaphore();
int Wait_Semaphore(SSL* ssl);
void Cleanup_Semaphore();

//меню содержит: данные клиента, вызвавшего эту функцию, и сокет
void Menu_Role(int client_id, SSL* ssl);

#endif