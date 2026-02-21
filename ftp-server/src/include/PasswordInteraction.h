#ifndef PASSWORD_INTERACTION_H
#define PASSWORD_INTERACTION_H

#include "Header.h"

int Parse_Password(const char* binary_password, unsigned char* binary_salt, unsigned char* binary_hash);
void Merge_Password(unsigned char* binary_password, const unsigned char* binary_salt, const unsigned char* binary_hash);
int Base64_Encode(const unsigned char* binary_password, char* encoded_password);
int Base64_Decode(const char* encoded_password, unsigned char* binary_password);
int Hash_Password(const char* password, unsigned char* binary_salt, unsigned char* binary_hash);

#endif
