#include "ChangeUsersConf.h"
#include "CheckConf.h"
#include "Logger.h"

#define TOKENS 9

//функции ввода
int Enter_Change(SSL* ssl, int numbers[], char* change_str);
int Enter_Add(SSL* ssl, char* login, char* password, char* role, char* root_path, 
    char* file_mask, char* size_lim, char* rate_lim, char* con_lim);
int Enter_Delete(SSL* ssl);

//функции логики изменения, добавления, удаления
int Change(int num_line, int choice, char* change_str);
int Add(char* login, char* password, char* role, char* root_path, char* file_mask, char* size_lim, 
    char* rate_lim, char* con_lim);
int Delete(int line_count);

//вспомогательные функции
int Password(char* password, char* encoded_password);
int Find_Users_Conf(char* login);

//временная функция получения ответа от клиента
int Get_Response(int sock, char* answer)
{
    int bytes_recv;
    
    bytes_recv = recv(sock, answer, RESP_BUFFER, 0);
    if (bytes_recv <= 0)    {
        perror("Recv error");
        return 1;
    }

    return 0;
}

//отправка сообщения и принятие ответа от пользователя
int Get_Data(int sock, char* message, char* answer)
{
    //получение ответа
    if (Get_Response(sock, answer) == 1)    {
        return 1;
    }

    return 0;
}

//изменение разрешений пользователя
void Change_Permission(SSL* ssl)
{
    int numbers[2]; //номер строки и выбор, что изменить в ней
    char change_str[BUF_LEN] = {0}; //изменяемая строка
    char message[RESP_BUFFER] = {0}; //сообщение пользователю

    strncpy(message, "You want to change user permission\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }

    if (Enter_Change(ssl, numbers, change_str) == 1) return;
    if (Change(numbers[0], numbers[1], change_str) == 1) return;    
    
    strncpy(message, "Successful Operation!\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }
}

//добавление в user.conf нового пользователя
void Add_Users_Conf(SSL* ssl)
{
    char message[RESP_BUFFER] = {0}; 
    char login[USERNAME_LEN] = {0}; 
    char password[PASSWORD_LEN] = {0}; 
    char role[BUF_LEN] = {0};
    char root_path[PATH_MAX] = {0};
    char file_mask[PASS_LEN] = {0};
    char size_lim[BUF_LEN] = {0};
    char rate_lim[BUF_LEN] = {0};
    char con_lim[BUF_LEN] = {0};

    strncpy(message, "You want to add a user\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }

    //проверка, что при добавлении не превысится маскимальное количество пользователей
    if ((users_count + 1) >= server_conf.max_users)    {
        strncpy(message, "The maximum number of clients on the server has been reached\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return; 
        }
        return;
    }

    if (Enter_Add(ssl, login, password, role, root_path, file_mask, size_lim, rate_lim, con_lim) == 1) 
        return;
    if (Add(login, password, role, root_path, file_mask, size_lim, rate_lim, con_lim) == 1)
        return;
    
    strncpy(message, "Successful Operation!\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }
}

//удаление пользователя из users.conf
void Del_Users_Conf(SSL* ssl)
{
    char message[RESP_BUFFER]; //сообщение для отправки
    int line_count; //номер строки для удаления

    strncpy(message, "You want to delete a user\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }

    line_count = Enter_Delete(ssl);
    if (line_count == -1) return;
    if (Delete(line_count) == 1) return;
    
    strncpy(message, "Successful Operation!\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return; 
    }
}



//---------------- функции ввода -------------------

//ввод для изменения разрешения пользователя
int Enter_Change(SSL* ssl, int numbers[], char* change_str)
{
    char message[RESP_BUFFER] = {0}; //сообщение пользователю
    char* answer;

    /*strncpy(message, "Enter the user's number for changes\n", sizeof(message));
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
        perror("Sending error");
        return 1; 
    }*/
    
    //вывод файла users.conf
    if (Print_Users_Conf(ssl) == 1)    {
        return 1;
    }

    //запрос на получение номера строки
    char* msg = "Enter line number: ";
    ProtoHeader hdr;
    void* binary_answer = NULL;

    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;


    answer = malloc(hdr.length + 1);
    memcpy(answer, binary_answer, hdr.length);
    answer[hdr.length] = '\0';

    answer[strcspn(answer, "\r\n")] = '\0';
    Trim_Spaces(answer);

    free(binary_answer);
    
    if (Is_Integer(answer) == 1)    {
        strncpy(message, "This is not an integer\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }
    numbers[0] = atoi(answer);
    free(answer);

    //проверка корректности номера
    if (numbers[0] < 1 || numbers[0] > users_count)    {
        strncpy(message, "This line is not in the file\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }

    //сборка длинного сообщения
    strncpy(message, "Edit:\n1. The role\n", sizeof(message));
    strcat(message, "2. The maximum size of the downloaded file\n"); 
    strcat(message, "3. Rate limiting\n"); 
    strcat(message, "4. The limit of simultaneous connections for one user\n"); 
    strcat(message, "Select your choice: "); 

    //запрос на получение выбранной части строки для изменения
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    answer = malloc(hdr.length + 1);
    memcpy(answer, binary_answer, hdr.length);
    answer[hdr.length] = '\0';

    answer[strcspn(answer, "\r\n")] = '\0';
    Trim_Spaces(answer);

    free(binary_answer);
    
    if (Is_Integer(answer) == 1)    {
        strncpy(message, "This is not an integer\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }
    numbers[1] = atoi(answer);
    free(answer);

    switch (numbers[1])    {
        case 1:
            //ввод роли
            char* change_message = "Enter the role: ";
            if (Send_Packet(ssl, CMD_ADMIN, ST_OK, change_message, strlen(change_message)) == -1) return 1;
            if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

            memcpy(change_str, binary_answer, hdr.length);
            change_str[hdr.length] = '\0';

            change_str[strcspn(change_str, "\r\n")] = '\0';
            Trim_Spaces(change_str);
            free(binary_answer);
            break;
        case 2:
            //ввод лимита на размер
            change_message = "Enter the maximum size of the downloaded file: ";
            if (Send_Packet(ssl, CMD_ADMIN, ST_OK, change_message, strlen(change_message)) == -1) return 1;
            if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

            memcpy(change_str, binary_answer, hdr.length);
            change_str[hdr.length] = '\0';

            change_str[strcspn(change_str, "\r\n")] = '\0';
            Trim_Spaces(change_str);
            free(binary_answer);
            break;
        case 3:
            //ввод скорости передачи
            change_message = "Enter the rate limiting: ";
            if (Send_Packet(ssl, CMD_ADMIN, ST_OK, change_message, strlen(change_message)) == -1) return 1;
            if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

            memcpy(change_str, binary_answer, hdr.length);
            change_str[hdr.length] = '\0';

            change_str[strcspn(change_str, "\r\n")] = '\0';
            Trim_Spaces(change_str);
            free(binary_answer);
            break;
        case 4:
            //ввод количества подключений
            change_message = "Enter the limit of simultaneous connections for one user: ";
            if (Send_Packet(ssl, CMD_ADMIN, ST_OK, change_message, strlen(change_message)) == -1) return 1;
            if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

            memcpy(change_str, binary_answer, hdr.length);
            change_str[hdr.length] = '\0';

            change_str[strcspn(change_str, "\r\n")] = '\0';
            Trim_Spaces(change_str);
            free(binary_answer);
            break;
        default:
            //невереный ввод
            strncpy(message, "Unknown choice\n", sizeof(message));
            if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
                perror("Sending error");
                return 1; 
            }
            return 1;
    }

    //проверка лимитов: является целым числом или нет
    if (numbers[1] != 1)    {
        if (Check_Limits(change_str) == 1)    {
            strncpy(message, "It is not an integer\n", sizeof(message));
            if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
                perror("Sending error");
                return 1; 
            }
            return 1;
        }
    }

    return 0;
}

//ввод для добавления пользователя
int Enter_Add(SSL* ssl, char* login, char* password, char* role, char* root_path, 
    char* file_mask, char* size_lim, char* rate_lim, char* con_lim)
{
    char message[RESP_BUFFER] = {0}; 
    char pass[PASSWORD_LEN] = {0};
    ProtoHeader hdr;
    void* binary_answer = NULL;


    //ввод логина
    char* msg = "Enter login user (no longer than 32 characters): ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(login, binary_answer, hdr.length);
    login[hdr.length] = '\0';

    login[strcspn(login, "\r\n")] = '\0';
    Trim_Spaces(login);
    free(binary_answer);

    if (Check_Logins(login) == 1)    {
        strncpy(message, "Invalid login\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error"); 
        }
        return 1;
    }

    //ввод пароля
    msg = "Enter password user (no longer than 64 characters): ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(pass, binary_answer, hdr.length);
    pass[hdr.length] = '\0';

    pass[strcspn(pass, "\r\n")] = '\0';
    Trim_Spaces(pass);
    free(binary_answer);

    if (Password(pass, password) == 1)    {
        return 1;
    }
    password[strcspn(password, "\r\n")] = '\0';

    if (Check_Passwords(password) == 1)    {
        strncpy(message, "Invalid password\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
        }
        return 1;
    }

    //ввод роли
    msg = "Enter role user (admin / user): ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(role, binary_answer, hdr.length);
    role[hdr.length] = '\0';

    role[strcspn(role, "\r\n")] = '\0';
    Trim_Spaces(role);
    free(binary_answer);

    //ввод маски (конкретная директория)
    msg = "Enter mask user (specific dictation): ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(root_path, binary_answer, hdr.length);
    root_path[hdr.length] = '\0';

    root_path[strcspn(root_path, "\r\n")] = '\0';
    Trim_Spaces(root_path);
    free(binary_answer);

    if (Check_Root_Directory(root_path) == 1)    {
        strncpy(message, "Invalid mask user (specific dictation)\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }

    //ввод маски (glob-выражение)
    msg = "Enter mask user (glob expression): ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(file_mask, binary_answer, hdr.length);
    file_mask[hdr.length] = '\0';

    file_mask[strcspn(file_mask, "\r\n")] = '\0';
    Trim_Spaces(file_mask);
    free(binary_answer);

    if (Check_File_Mask(file_mask) == 1)    {
        strncpy(message, "Invalid mask user (glob expression)\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }
    
    //ввод лимита размеров файлов
    msg = "Enter size of the downoloaded file: ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(size_lim, binary_answer, hdr.length);
    size_lim[hdr.length] = '\0';

    size_lim[strcspn(size_lim, "\r\n")] = '\0';
    Trim_Spaces(size_lim);
    free(binary_answer);
    
    if (Check_Limits(size_lim) == 1)    {
        strncpy(message, "Invalid size of the downoloaded file\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }
    
    //ввод лимита на скорость
    msg = "Enter rate limiting: ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(rate_lim, binary_answer, hdr.length);
    rate_lim[hdr.length] = '\0';

    rate_lim[strcspn(rate_lim, "\r\n")] = '\0';
    Trim_Spaces(rate_lim);
    free(binary_answer);
    
    if (Check_Limits(rate_lim) == 1)    {
        strncpy(message, "Invalid rate limiting\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }
    
    //ввод лимита подключений
    msg = "Enter the limit of simultaneous connections per user: ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(con_lim, binary_answer, hdr.length);
    con_lim[hdr.length] = '\0';

    con_lim[strcspn(con_lim, "\r\n")] = '\0';
    Trim_Spaces(con_lim);
    free(binary_answer);
    
    if (Check_Limits(con_lim) == 1)    {
        strncpy(message, "Invalid the limit of simultaneous connections per user\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return 1;
    }

    return 0;
}

//ввод для удаления пользователя
int Enter_Delete(SSL* ssl)
{
    char message[RESP_BUFFER]; //сообщение для отправки
    char login[USERNAME_LEN]; //логин
    char confirmation[2]; //подтверждение
    int line_count; //номер строки для удаления
    ProtoHeader hdr;
    void* binary_answer = NULL;

    //ввод логина
    char* msg = "Enter login user: ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(login, binary_answer, hdr.length);
    login[hdr.length] = '\0';

    login[strcspn(login, "\r\n")] = '\0';
    Trim_Spaces(login);
    free(binary_answer);

    //проверка, что пользователь есть в файле
    line_count = Find_Users_Conf(login);
    if (line_count == -1)    {
        strncpy(message, "This user is not in a system\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return -1;
    }

    //ввод подтверждения действия
    msg = "Are you sure you want to delete this user? [Y / N]: ";
    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, msg, strlen(msg)) == -1) return 1;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;

    memcpy(confirmation, binary_answer, hdr.length);
    confirmation[hdr.length] = '\0';

    confirmation[strcspn(confirmation, "\r\n")] = '\0';
    Trim_Spaces(confirmation);
    free(binary_answer);

    //проверка подтверждения
    if (strcmp(confirmation , "Y") != 0)    {
        strncpy(message, "Cancellation of the operation\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
        return -1;
    }

    return line_count;
}



//---------------- функции логики изменения, добавления, удаления -------------------

//логика изменения разрешения пользователя
int Change(int num_line, int choice, char* change_str)
{
    //открытие файла users.conf
    FILE* fp = fopen(CONFIG_FILE, "r");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        Log_Event(LOG_SERVER_ERROR, "Error occured while opening users.conf");
        return 1;
    }
    
    //создание временного файла temp.txt
    char* temp_path = "temp.txt";
    FILE* fp_tmp = fopen(temp_path, "w");
    if (fp_tmp == NULL)    {
        perror("Error creating temporary file");
        Log_Event(LOG_SERVER_ERROR, "Error creating temporary file");
        fclose(fp);
        return 1;
    }

    //копирование строк из users.conf в temp.txt, но с изменённой строкой
    char buffer[BUF_LEN * 2]; //строка в файле
    int current_line = 0; //номер строки
    while (fgets(buffer, sizeof(buffer), fp) != NULL)    {
        current_line++;
        if (current_line != num_line)    {
            fputs(buffer, fp_tmp); //запись без изменений
            continue;
        }
        
        //разбитие нужную строку на токены
        buffer[strcspn(buffer, "\n")] = '\0';
        int token_count = 0;
        char* token = strtok(buffer, ":");
        char new_line[BUF_LEN * TOKENS + 10] = "\0"; //длина каждого токена + на выделение памяти на ":"         
        while (token != NULL && token_count < TOKENS)    {
            switch (choice)    {
                case 1:
                    //изменение роли
                    if (token_count == 2)    {
                        if (strcmp(change_str, "admin") == 0)    {
                            strcat(new_line, "admin:rw:");
                        } else    {
                            strcat(new_line, "user:r:");
                        } 
                        token_count += 2;
                        token = strtok(NULL, ":");
                        token = strtok(NULL, ":");
                        continue;
                    }  
                    break;
                case 2:
                    //изменение лимита размера файла
                    if (token_count == 6)    {
                        strcat(new_line, change_str);  
                        strcat(new_line, ":");
                        token_count++;
                        token = strtok(NULL, ":");
                        continue;
                    }
                    break;
                case 3:
                    //изменение лимита скорости передачи
                    if (token_count == 7)    {
                        strcat(new_line, change_str);  
                        strcat(new_line, ":");
                        token_count++;
                        token = strtok(NULL, ":");
                        continue;
                    }
                    break;
                case 4:
                    //изменение лимита максимального количетсва подключений
                    if (token_count == 8)    {
                        strcat(new_line, change_str);  
                        token_count++;
                        token = strtok(NULL, ":");
                        continue;
                    }
                    break;
            }

            char part_line[BUF_LEN]; //для новой строки
            strncpy(part_line, token, sizeof(part_line) - 1);
            part_line[sizeof(part_line) - 1] = '\0';

            if (token_count != (TOKENS - 1))    {
                //добавляем ко всем ":"
                strcat(new_line, part_line);
                strcat(new_line, ":");
            } else    {
                //в последней ":" не требуется
                strcat(new_line, part_line);
            }   
                            
            token_count++;
            token = strtok(NULL, ":");
        }
           
        fprintf(fp_tmp, "%s\n", new_line); //запись изменённой строки
    }

    //закрываем файлы
    fclose(fp);
    fclose(fp_tmp);
                
    //заменяем исходный файл временным
    remove(CONFIG_FILE);
    rename(temp_path, CONFIG_FILE);  
    
    return 0;
}

//логика добавления пользователя
int Add(char* login, char* password, char* role, char* root_path, char* file_mask, char* size_lim, 
    char* rate_lim, char* con_lim)
{
    char new_line[BUF_LEN * TOKENS + 10] = {0}; //новая строка в файле

    FILE* fp = fopen(CONFIG_FILE, "a");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        Log_Event(LOG_SERVER_ERROR, "Error occured while opening users.conf");
        return 1;
    } 

    //создание новой строки
    if (strcmp(role, "admin") == 0)    {
        snprintf(new_line, sizeof(new_line), 
                "%s:%s:admin:rw:%s:%s:%s:%s:%s\n", 
                login, password, root_path, file_mask, size_lim, rate_lim, con_lim);
    } else    {
        snprintf(new_line, sizeof(new_line), 
                "%s:%s:user:r:%s:%s:%s:%s:%s\n", 
                login, password, root_path, file_mask, size_lim, rate_lim, con_lim);
    }

    //добавление данных в конец файла
    fputs(new_line, fp);

    fclose(fp);

    return 0;
}

//логика удаления пользователя
int Delete(int line_count)
{
    FILE* fp = fopen(CONFIG_FILE, "r");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        Log_Event(LOG_SERVER_ERROR, "Error occured while opening users.conf");
        return 1;
    } 

    //создание временного файла temp.txt
    char* temp_path = "temp.txt";
    FILE* fp_tmp = fopen(temp_path, "w");
    if (fp_tmp == NULL)    {
        perror("Error creating temporary file");
        Log_Event(LOG_SERVER_ERROR, "Error creating temporary file");
        fclose(fp);
        return 1;
    }

    //копирование строк из users.conf в temp.txt, но с удалённой строкой
    char buffer[BUF_LEN * 2]; //строка в файле
    int current_line = 1; //номер строки
    while (fgets(buffer, sizeof(buffer), fp) != NULL)    {
        if (line_count != current_line)    {
            fputs(buffer, fp_tmp);
        }
        current_line++;
    }

    //закрываем файлы
    fclose(fp);
    fclose(fp_tmp);
                
    //заменяем исходный файл временным
    remove(CONFIG_FILE);
    rename(temp_path, CONFIG_FILE); 

    users_count--;
    return 0;
}



//---------------- вспомогательные функции -------------------

//шифрование пароля
int Password(char* password, char* encoded_password)
{
    unsigned char binary_salt[SALT_LEN];
    unsigned char binary_hash[HASH_LEN];
    unsigned char binary_password[PASS_LEN];
    
    //хеширование пароля
    if (Hash_Password(password, binary_salt, binary_hash) != 0)    {
        perror("Password hashing error");
        Log_Event(LOG_SERVER_ERROR, "Password hashing error");
        return 1;
    }
    
    //объединение соли и хеша
    Merge_Password(binary_password, binary_salt, binary_hash);
    
    //кодирование для хранения в файле
    if (Base64_Encode(binary_password, encoded_password) < 0)    {
        perror("Encoding error");
        Log_Event(LOG_SERVER_ERROR, "Encoding error");
        return 1;
    }
    
    return 0;
}

//нахождение пользователя в users.conf
int Find_Users_Conf(char* login)
{
    int line_count = 1;
    for (int i = 0; i < users_count; i++)    {
        if (strcmp(users_db[i].username, login) == 0)    {
            return line_count;
        } else    {
            line_count++;
        }
    }
    return -1;
}