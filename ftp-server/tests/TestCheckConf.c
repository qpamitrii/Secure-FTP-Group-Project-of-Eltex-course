#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "CheckConf.h"

void Test_Check_Port()
{
    assert(Check_Port("8080") == 0);
    assert(Check_Port(" 8080") == 1);
    assert(Check_Port("0") == 1);
    assert(Check_Port("65536") == 1);

    printf("Test_Check_Port: passed\n");
}

void Test_Log_Level()
{
    assert(Check_Log_Level("ERROR") == 0);
    assert(Check_Log_Level(" ERROR") == 1);
    assert(Check_Log_Level("DEBUGing") == 1);

    printf("Test_Check_Log_Level: passed\n");
}

void Test_Check_Root_Directory()
{
    assert(Check_Root_Directory("tmp") == 0);
    assert(Check_Root_Directory("'%'tmp") == 1);
    assert(Check_Root_Directory("src/!war") == 1);

    printf("Test_Check_Root_Directory: passed\n");
}

void Test_Check_Logins()
{
    assert(Check_Logins("8080") == 0);
    assert(Check_Logins("logincan`tbelongerthen32characters") == 1);

    printf("Test_Check_Logins: passed\n");
}

void Test_Check_Permissions()
{
    assert(Check_Permissions("user", "r") == 0);
    assert(Check_Permissions("not a role", "r") == 1);
    assert(Check_Permissions("admin", "rwr") == 1);
    assert(Check_Permissions("admin", "w") == 1);
    assert(Check_Permissions("user", "a") == 1);
    assert(Check_Permissions("user", "wr") == 1);
    assert(Check_Permissions("user", "rwwwwwww") == 1);

    printf("Test_Check_Permissions: passed\n");
}

void Test_Check_Limits()
{
    assert(Check_Limits("1") == 0);
    assert(Check_Limits("01") == 1);
    assert(Check_Limits("0 ") == 1);
    assert(Check_Limits("-1") == 1);

    printf("Test_Check_Limits: passed\n");
}

int main(void)
{
    Test_Check_Port();
    Test_Log_Level();
    Test_Check_Root_Directory();
    Test_Check_Logins();
    Test_Check_Permissions();
    Test_Check_Limits();

    printf("All tests passed!\n");
    return 0;
}