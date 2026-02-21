#include "PrintRoles.h"
#include "Logger.h"

//вывести роль
void Print_Role(User *current_user, SSL* ssl)
{
    char message[RESP_BUFFER];
    
    if (current_user->is_admin == 1)    {
        strncpy(message, "Your role is admin\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ROLE, ST_OK, message, strlen(message)) == -1)    {
            perror("Sending error");
            return; 
        }
        return;
    } 

    if (current_user->can_download == 0 && current_user->can_upload == 1)    {
        strncpy(message, "Your role is uploader\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ROLE, ST_OK, message, strlen(message)) == -1)    {
            perror("Sending error");
            return; 
        }
        return;
    } else    {
        strncpy(message, "Your role is user\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ROLE, ST_OK, message, strlen(message)) == -1)    {
            perror("Sending error");
            return; 
        }
        return;
    }
}

//вывести users.conf
int Print_Users_Conf(SSL* ssl)
{
    FILE* fp = fopen(CONFIG_FILE, "r");

    if (fp == NULL)    {
        perror("Error in opening the users.conf");
        Log_Event(LOG_SERVER_ERROR, "Error in opening the users.conf");
        return 1;
    } 
    
    int line_num = 0; // Номер строки
    char buffer[BUF_LEN]; // Строка в файле
    char message[RESP_BUFFER]; // Отправляемое сообщение

    while ((fgets(buffer, sizeof(buffer), fp)) != NULL)    {
        line_num++;
        buffer[strcspn(buffer, "\r\n")] = '\0';
        snprintf(message, sizeof(message), "%d. %s\n", line_num, buffer);
        if (Send_Packet(ssl, CMD_AUTH, ST_OK, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
    }

    fclose(fp);

    return 0;
}