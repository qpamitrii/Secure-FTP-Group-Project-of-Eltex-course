#ifndef PRINT_ROLE_H
#define PRINTROLE__H

#include "Header.h"
#include "Protocol.h"

void Print_Role(User *current_user, SSL* ssl);
int Print_Users_Conf(SSL* ssl);

#endif