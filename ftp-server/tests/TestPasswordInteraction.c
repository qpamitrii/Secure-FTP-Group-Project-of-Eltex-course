#include <assert.h>
#include "PasswordInteraction.h"
#include "CheckAuthorization.h"

void Test_Parse_Password()
{
    unsigned char buffer[SALT_LEN + HASH_LEN];
    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];

    for (int i = 0; i < SALT_LEN + HASH_LEN; i++)    {
        buffer[i] = (const unsigned char)i;
    }

    int res = Parse_Password((char*)buffer, salt, hash);
    assert(res == 0);

    for (int i = 0; i < SALT_LEN; i++)    {
        assert(salt[i] == i);
    }

    for (int i = 0; i < HASH_LEN; i++)    {
        assert(hash[i] == i + SALT_LEN);
    }

    res = Parse_Password(NULL, salt, hash);
    assert(res == -1);

    res = Parse_Password((char*)buffer, NULL, hash);
    assert(res == -1);

    res = Parse_Password((char*)buffer, salt, NULL);
    assert(res == -1);

    printf("Test_Parse_Password: passed\n");
}

void Test_Merge_Password(void)
{
    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];
    unsigned char result[SALT_LEN+HASH_LEN];

    for (int i = 0; i < SALT_LEN; i++)    {
        salt[i] = (unsigned char)i;
    }
    for (int i = 0; i < HASH_LEN; i++)    {
        hash[i] = (unsigned char)(i + 100);
    }

    Merge_Password(result, salt, hash);

    assert(memcmp(result, salt, SALT_LEN) == 0);
    assert(memcmp(result + SALT_LEN, hash, HASH_LEN) == 0);

    printf("Test_Merge_Password: passed\n");
}

void Test_Base64_Encode_Decode(void)
{
    unsigned char password[PASS_LEN];
    for (int i = 0; i < PASS_LEN; i++) password[i] = i;

    char encoded[ENCODED_LEN];
    unsigned char decoded[PASS_LEN];

    int enc_len = Base64_Encode(password, encoded);
    assert(enc_len == ENCODED_LEN);   
    assert(encoded[enc_len] == '\0'); 

    int dec_len = Base64_Decode(encoded, decoded);
    assert(dec_len == PASS_LEN);     
    assert(memcmp(password, decoded, PASS_LEN) == 0); 

    printf("Test_Base64_Encode_Decode: passed\n");
}

void Test_Base64_Decode_With_Wrong_Length(void)
{
    char encoded[] = "AAAAAAA";

    unsigned char decoded[PASS_LEN];

    int dec_len = Base64_Decode(encoded, decoded);
    assert(dec_len == -1);

    printf("Test_Base64_Decode_With_Wrong_Length: passed\n");
}

void Test_Hash_Password(void)
{
    const char *password = "super_secret";
    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];

    memset(salt, 0, SALT_LEN);
    memset(hash, 0, HASH_LEN);

    int res = Hash_Password(password, salt, hash);
    assert(res == 0);

    int zero = 1;
    for (int i = 0; i < SALT_LEN; i++)    {
        if (salt[i] != 0) {
            zero = 0;
            break;
        }
    }
    assert(zero == 0);

    zero = 1;
    for (int i = 0; i < HASH_LEN; i++)    {
        if (hash[i] != 0) {
            zero = 0;
            break;
        }
    }
    assert(zero == 0);

    printf("Test_Hash_Password: passed\n");
}

void Test_Password_Interaction(void)
{
    const char *password = "StrongPassword123!StrongPassword12,gsg9534756346h35-693-765523#@($_@^#_@(^_*{^@&$^3!StrongPassword12gPassword123!";

    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];

    unsigned char merged[PASS_LEN];
    unsigned char decoded[PASS_LEN];

    unsigned char parsed_salt[SALT_LEN];
    unsigned char parsed_hash[HASH_LEN];

    char encoded[ENCODED_LEN];

    assert(Hash_Password(password, salt, hash) == 0);\

    Merge_Password(merged, salt, hash);

    int enc_len = Base64_Encode(merged, encoded);
    assert(enc_len == ENCODED_LEN);

    printf("Base64 encoded password: %s\n", encoded);

    int dec_len = Base64_Decode(encoded, decoded);
    assert(dec_len == PASS_LEN);

    assert(Parse_Password((const char *)decoded, parsed_salt, parsed_hash) == 0);

    assert(Check_Password(password, parsed_salt, parsed_hash) == 1);

    assert(Check_Password("WrongPassword", parsed_salt, parsed_hash) == 0);

    printf("Password full flow test PASSED\n");
}

int main()
{
    Test_Parse_Password();
    Test_Merge_Password();
    Test_Base64_Encode_Decode();
    Test_Base64_Decode_With_Wrong_Length();
    Test_Hash_Password();
    Test_Password_Interaction();
    
    printf("All PasswordInteraction tests passed\n");
    return 0;
}