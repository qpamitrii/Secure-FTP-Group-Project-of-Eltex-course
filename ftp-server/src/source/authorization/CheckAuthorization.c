#include "CheckAuthorization.h"
#include "Logger.h"
#include "Header.h"

 //проверка логина
int Check_Login(const char* login)
{
    for (int i = 0; i < server_conf.max_users; i++)    {
        if (strcmp(users_db[i].username, login) == 0)    {
            return 0;
        }
    }

    return -1;
}

 //проверка пароля
int Check_Password(const char* password, const unsigned char* salt, const unsigned char* expected_hash) 
{

    unsigned char hash[HASH_LEN];

    if (PKCS5_PBKDF2_HMAC(password, strlen(password), salt, SALT_LEN, ITERATIONS, EVP_sha256(), HASH_LEN, hash) != 1)    {
        return -1;
    }

    if (CRYPTO_memcmp(hash, expected_hash, HASH_LEN) != 0)    {
        return 0;
    }

    return 1;
}