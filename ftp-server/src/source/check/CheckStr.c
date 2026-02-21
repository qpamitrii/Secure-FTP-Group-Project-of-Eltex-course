#include <ctype.h>
#include <string.h>
#include "CheckStr.h"

//проверка, является ли строка целым числом
int Is_Integer(const char *str) 
{
    //пустая строка
    if (str == NULL || *str == '\0')    {
        return 0; 
    }
    
    //сама проверка
    while (*str != '\0')    {
        if (!isdigit((unsigned char)*str))    {
            return 1;
        }
        str++;
    }
    
    return 0;
}

//удаление пробелов
void Trim_Spaces(char *str) 
{
    int i = strlen(str) - 1;
    
    //удаление пробелов в конце
    while (i >= 0 && str[i] == ' ')    {
        str[i] = '\0';
        i--;
    }
    
    //удаление пробелов в начале
    int start = 0;
    while (str[start] == ' ')    {
        start++;
    }
    
    if (start > 0)    {
        memmove(str, str + start, strlen(str + start) + 1);
    }
}