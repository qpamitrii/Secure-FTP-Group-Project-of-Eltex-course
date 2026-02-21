#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "CheckStr.h"

void Test_Is_Integer()
{
    assert(Is_Integer("10") == 0);
    assert(Is_Integer("1k") == 1);
    assert(Is_Integer("-10") == 1);
    assert(Is_Integer("+20") == 1);

    printf("Test_Is_Integer: passed\n");
}

void Test_Trim_Spaces()
{
    char line_1[] = "text";
    char line_2[] = " text";
    char line_3[] = "text   ";
    char line_4[] = "  text ";
    char line_5[] = "\0";
    char line_6[] = "     ";
    char line_7[] = "";

    Trim_Spaces(line_1);
    Trim_Spaces(line_2);
    Trim_Spaces(line_3);
    Trim_Spaces(line_4);
    Trim_Spaces(line_5);
    Trim_Spaces(line_6);
    Trim_Spaces(line_7);

    assert(strcmp(line_1, "text") == 0);
    assert(strcmp(line_2, "text") == 0);
    assert(strcmp(line_3, "text") == 0);
    assert(strcmp(line_4, "text") == 0);
    assert(strcmp(line_5, "") == 0);
    assert(strcmp(line_6, "") == 0);
    assert(strcmp(line_7, "") == 0);

    printf("Test_Trim_Spaces: passed\n");
}

int main(void)
{
    Test_Is_Integer();
    Test_Trim_Spaces();

    printf("All tests passed!\n");
    return 0;
}