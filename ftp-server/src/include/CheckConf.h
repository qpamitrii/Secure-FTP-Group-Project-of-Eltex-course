#ifndef CHECK_CONF_H
#define CHECK_CONF_H

#include "Header.h"
#include "CheckStr.h"

//возвращение файла к прежнему состоянию
void Return_Conf(char* old_line, char* path);

//проверка server.conf
int Check_Port(const char* line);
int Check_Max_Users(const char* line);
int Check_Log_Level(const char* line);
int Check_Root_Directory(const char* line);

//проверка users.conf
int Check_Logins(const char* line);
int Check_Passwords(const char* line);
int Check_Permissions(const char* role, const char* perm);
int Check_File_Mask(const char* line);
int Check_Limits(const char* line);

#endif