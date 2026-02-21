#ifndef CHANGE_USERS_CONF_H
#define CHANGE_USERS_CONF_H

#include "Header.h"
#include "PrintRoles.h"
#include "Protocol.h"
#include "PasswordInteraction.h"
#include "CheckStr.h"

int Get_Response(int sock, char* answer);
int Get_Data(int sock, char* message, char* answer);
void Change_Permission(SSL* ssl);
void Add_Users_Conf(SSL* ssl);
void Del_Users_Conf(SSL* ssl);

#endif