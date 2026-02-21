#include "PasswordInteraction.h"

//разделение пароля на соль и хеш
int Parse_Password(const char* binary_password, unsigned char* binary_salt, unsigned char* binary_hash)
{
    if (!binary_password || !binary_salt || !binary_hash)    {
        return -1;
    }

    memcpy(binary_salt, binary_password, SALT_LEN);
    memcpy(binary_hash, binary_password + SALT_LEN, HASH_LEN);

    return 0;
}

//соединение соли и хеша
void Merge_Password(unsigned char* binary_password, const unsigned char* binary_salt, const unsigned char* binary_hash) 
{
    memcpy(binary_password, binary_salt, SALT_LEN);
    memcpy(binary_password + SALT_LEN, binary_hash, HASH_LEN);
}
//кодирование в base64 для хранения
int Base64_Encode(const unsigned char* binary_password, char* encoded_password) 
{
    int len = EVP_EncodeBlock((unsigned char*)encoded_password, binary_password, PASS_LEN);
    if (len != ENCODED_LEN)    {
        return -1;
    }

    encoded_password[len] = '\0'; 

    return len;
}

//декодирование из base64 для взаимодействия
int Base64_Decode(const char* encoded_password, unsigned char* binary_password) 
{
    if (strlen(encoded_password) != ENCODED_LEN)    {
        return -1;
    }

    int len = EVP_DecodeBlock(binary_password, (const unsigned char*)encoded_password, ENCODED_LEN);

    if (len != PASS_LEN)    {
        return -1;
    }

    return len;
}

//хеширование пароля
int Hash_Password(const char* password, unsigned char* binary_salt, unsigned char* binary_hash) 
{
    if (RAND_bytes(binary_salt, SALT_LEN) != 1)    {
        return -1;
    }

    if (PKCS5_PBKDF2_HMAC(password, strlen(password), binary_salt, SALT_LEN, ITERATIONS, EVP_sha256(), HASH_LEN, binary_hash) != 1)    {
        return -1;
    }

    return 0;
}

