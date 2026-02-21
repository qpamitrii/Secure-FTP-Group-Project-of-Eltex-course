#include <glob.h>
#include <stdio.h>
#include "CheckConf.h"
#include "PasswordInteraction.h"
#include "Logger.h"

//возвращение конфига к предыдущему состоянию
void Return_Conf(char* old_line, char* path)
{
    //создание временного файла new_conf.txt
    char* temp_path = "new_conf.txt";
    FILE* fp_tmp = fopen(temp_path, "w");
    if (fp_tmp == NULL)    {
        perror("Error creating temporary file");
        Log_Event(LOG_SERVER_ERROR, "Error creating temporary file");
        return;
    }

    //записываем старую строку в файл
    fputs(old_line, fp_tmp);
 
    //заменяем исходный файл временным
    fclose(fp_tmp);
    remove(path);
    rename(temp_path, path); 
}



//---------------- функции проверки server.conf -------------------

//проверка порта
int Check_Port(const char* line)
{
    //целое ли число
    if (Is_Integer(line) == 1)    {
        printf("[System]: port can`t be not integer\n");
        Log_Event(LOG_SERVER_ERROR, "port can`t be not integer");
        return 1;
    }

    //больше нуля
    if (atoi(line) <= 0)    {
        printf("[System]: port must be more zero\n");
        Log_Event(LOG_SERVER_ERROR, "port must be more zero");
        return 1;
    }

    //меньше 65535
    if (atoi(line) > 65535)    {
        printf("[System]: port must be less 65535\n");
        Log_Event(LOG_SERVER_ERROR, "port must be less 65535");
        return 1;
    }

    return 0;
}

//проверка максимального количества пользователей
int Check_Max_Users(const char* line)
{
    //целое ли число
    if (Is_Integer(line) == 1)    {
        printf("[System]: max users can`t be not integer\n");
        Log_Event(LOG_SERVER_ERROR, "max users can`t be not integer");
        return 1;
    }

    //max_users > количества пользователей в users.conf
    if (users_count > atoi(line))    {
        printf("[System]: max users can`t be more than number of users in users.conf\n");
        Log_Event(LOG_SERVER_ERROR, "max users can`t be more than number of users in users.conf");
        return 1;
    } 

    return 0;
}

//проверка уровня логирования
int Check_Log_Level(const char* line)
{
    int not_log = 0;
    if (strcmp(line, "DEBUG") != 0) not_log++;
    if (strcmp(line, "INFO") != 0) not_log++;
    if (strcmp(line, "WARN") != 0) not_log++;
    if (strcmp(line, "ERROR") != 0) not_log++;
    if (strcmp(line, "FATAL") != 0) not_log++;
    if (strcmp(line, "TRACE") != 0) not_log++;

    //не относится к уровню логирования
    if (not_log == 6)    {
        printf("[System]: there is no such log level\n");
        Log_Event(LOG_SERVER_ERROR, "there is no such log level");
        return 1;
    }

    return 0;    
}

//проверка корневой директории
int Check_Root_Directory(const char* line)
{
    //слишком длинный путь
    if (strlen(line) > PATH_MAX - 1)    {
        printf("[System]: root directory is too long\n");
        Log_Event(LOG_SERVER_ERROR, "root directory is too long");
        return 1;
    }

    //нет ли спецсимволов
    if (strpbrk(line, 
            "!@#$^&*()+={}[]|:;'<>,?§±«»°•©®™¶†‡∞≠≤≥≈÷×√∆∇∂∫∑∏∞µαβγδεζηθικλμνξοπρστυφχψω"))    {
        printf("[System]: special characters can`t be in the path\n");
        Log_Event(LOG_SERVER_ERROR, "special characters can`t be in the path");
        return 1;
    }

    //отдельная проверка для '%'
    if (strchr(line, '%'))    {
        printf("[System]: '%c' can`t be in the path\n", '%');
        Log_Event(LOG_SERVER_ERROR, "'%c' can`t be in the path", '%');
        return 1;
    }

    return 0;
}



//---------------- функции проверки users.conf -------------------

//проверка логина
int Check_Logins(const char* line)
{
    //длина не больше 32
    if (strlen(line) > (USERNAME_LEN - 1))    {
        printf("[System]: login can`t be longer then 32 characters\n");
        Log_Event(LOG_SERVER_ERROR, "login can`t be longer then 32 characters");
        return 1;
    }

    //нет одинаковых логинов
    if (users_db)    {
        for (int i = 0; i < server_conf.max_users; i++)    {
            if (strcmp(users_db[i].username, line) == 0)    {
                printf("[System]: the file can't have the same logins\n");
                Log_Event(LOG_SERVER_ERROR, "the file can't have the same logins");
                return 1;
            }
        }
    }

    return 0;
}

//проверка пароля
int Check_Passwords(const char* line)
{
    //длина не больше 64
    if (!(strlen(line) == (PASSWORD_LEN - 1)))    {
        printf("[System]: password must have length = 64 characters\n");
        Log_Event(LOG_SERVER_ERROR, "password must have length = 64 characters");
        return 1;
    }

    //пароль зашифрован
    unsigned char binary_password[PASS_LEN] = {0};
    if (Base64_Decode(line, binary_password) == -1)    {
        printf("[System]: password can`t be unencrypted\n");
        Log_Event(LOG_SERVER_ERROR, "password can`t be unencrypted");
        return 1;
    }

    return 0;
}

//проверка роли и разрешений
int Check_Permissions(const char* role, const char* perm)
{
    int not_role = 0;
    if (strcmp(role, "admin") != 0) not_role++;
    if (strcmp(role, "user") != 0) not_role++;

    //правильная ли роль
    if (not_role == 2)    {
        printf("[System]: role can be only admin or user\n");
        Log_Event(LOG_SERVER_ERROR, "role can be only admin or user");
        return 1;
    }

    //длина разрешений не больше 2
    if (strlen(perm) > 2)    {
        printf("[System]: permissions can`t be longer then 2 characters\n");
        Log_Event(LOG_SERVER_ERROR, "permissions can`t be longer then 2 characters");
        return 1;
    }

    //у админа все права
    if (strcmp(role, "admin") == 0 && strcmp(perm, "rw") != 0)    {
        printf("[System]: admin must have 'rw' rights\n");
        Log_Event(LOG_SERVER_ERROR, "admin must have 'rw' rights");
        return 1;
    }

    //в разрешениях не может быть других символов кроме 'r' и/или 'w'
    if ((strlen(perm) == 1) && !((strcmp(perm, "r") == 0) || (strcmp(perm, "w") == 0)))    {
        printf("[System]: perm must have characters 'r' and/or 'w'\n");
        Log_Event(LOG_SERVER_ERROR, "perm must have characters 'r' and/or 'w'");
        return 1;
    }

    //правильный порядок 'rw', нет других символов
    if ((strlen(perm) == 2) && (strcmp(perm, "rw") != 0))    {
        printf("[System]: perm must have characters 'r' and/or 'w', and go in that order: 'rw'\n");
        Log_Event(LOG_SERVER_ERROR, "perm must have characters 'r' and/or 'w', and go in that order: 'rw'");
        return 1;
    }

    return 0;
}

//проверка glob-выражения
int Check_File_Mask(const char* line)
{
    //слишком длинное выражение
    if (strlen(line) > PASSWORD_LEN - 1)    {
        printf("[System]: file mask is too long\n");
        Log_Event(LOG_SERVER_ERROR, "file mask is too long");
        return 1;
    }

    glob_t globbuf;
    int result = glob(line, GLOB_NOCHECK | GLOB_NOSORT, NULL, &globbuf);
    globfree(&globbuf);
    
    if (result != 0)    {
        printf("[System]: invalid glob expression\n");
        Log_Event(LOG_SERVER_ERROR, "invalid glob expression");
        return 1;
    } 
    
    return 0; 
}

//проверка лимитов
int Check_Limits(const char* line)
{
    //целое ли число
    if (Is_Integer(line) == 1)    {
        printf("[System]: limits can`t be not integer\n");
        Log_Event(LOG_SERVER_ERROR, "limits can`t be not integer");
        return 1;
    }

    //число не может начинать с нуля
    if (line[0] == '0' && line[1] != '\0')    {
        printf("[System]: the number cannot start from zero\n");
        Log_Event(LOG_SERVER_ERROR, "the number cannot start from zero");
        return 1;
    }

    return 0;
}