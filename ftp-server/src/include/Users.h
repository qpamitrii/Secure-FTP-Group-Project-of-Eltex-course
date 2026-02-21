#ifndef USERS_H
#define USERS_H
#include "Header.h"

void Parse_Permissions(User *u, char *perm_str);
void Load_Users(void);
void *Config_Monitor_Thread(void *arg);
int Init_Users_DB();
void Free_Users_DB();

#endif