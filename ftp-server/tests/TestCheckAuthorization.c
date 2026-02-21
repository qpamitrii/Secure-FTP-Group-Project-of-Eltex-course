#include <assert.h>
#include "CheckAuthorization.h"
#include "Users.h"

void Test_Check_Login(void)
{
    users_db = calloc(server_conf.max_users, sizeof(User));

    
    strcpy(users_db[0].username, "alice");
    strcpy(users_db[1].username, "bob");
    // Пользователь существует
    assert(Check_Login("alice") == 0);
    assert(Check_Login("bob") == 0);

    // Пользователь не существует
    assert(Check_Login("charlie") == -1);

    free(users_db);
    printf("test_check_login: passed\n");
}

void Test_Check_Password(void)
{
    const char* password = "supersecret";

    unsigned char salt[SALT_LEN];
    unsigned char expected_hash[HASH_LEN];

    // создаём соль
    if (RAND_bytes(salt, SALT_LEN) != 1) {
        printf("Failed to generate salt\n");
        return;
    }

    // создаём правильный хэш
    if (PKCS5_PBKDF2_HMAC(password, strlen(password),salt, SALT_LEN, ITERATIONS, EVP_sha256(), HASH_LEN, expected_hash) != 1) {
        printf("Failed to generate hash\n");
        return;
    }

    // Верный пароль
    assert(Check_Password("supersecret", salt, expected_hash) == 1);

    // Неверный пароль
    assert(Check_Password("wrongpass", salt, expected_hash) == 0);

    printf("test_check_password: passed\n");
}

int main(void)
{
    Load_Server();
    Test_Check_Login();
    Test_Check_Password();

    printf("All login/password tests passed\n");
    return 0;
}