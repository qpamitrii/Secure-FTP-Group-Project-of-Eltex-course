#ifndef CHECK_AUTHORIZATION_H
#define CHECK_AUTHORIZATION_H

#include "Header.h"

int Check_Login(const char* login);
int Check_Password(const char* password, const unsigned char* salt, const unsigned char* expected_hash);

#endif